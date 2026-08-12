use std::fmt::Display;
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::config::GpsMode;
use chrono::{DateTime, Local, TimeDelta};
use log::{info, warn};
use rayhunter::util::RuntimeMetadata;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{
    fs::{self, File, OpenOptions, try_exists},
    io::AsyncWriteExt,
};

#[derive(Debug, Error)]
pub enum RecordingStoreError {
    #[error("Can't close an entry when there's no current entry")]
    NoCurrentEntry,
    #[error("An entry with that name doesn't exist")]
    NoSuchEntryError,
    #[error("Couldn't create file: {0}")]
    CreateFileError(tokio::io::Error),
    #[error("Couldn't read file: {0}")]
    ReadFileError(tokio::io::Error),
    #[error("Couldn't write file: {0}")]
    WriteFileError(tokio::io::Error),
    #[error("Couldn't delete file: {0}")]
    DeleteFileError(tokio::io::Error),
    #[error("Couldn't open directory at path: {0}")]
    OpenDirError(tokio::io::Error),
    #[error("Couldn't read manifest file: {0}")]
    ReadManifestError(tokio::io::Error),
    #[error("Couldn't write manifest file: {0}")]
    WriteManifestError(tokio::io::Error),
    #[error("Couldn't parse QMDL store manifest file: {0}")]
    ParseManifestError(toml::de::Error),
    #[error("Insufficient disk space: {0}MB available, {1}MB required")]
    InsufficientDiskSpace(u64, u64),
    #[error("GPS storage directory not found")]
    GpsStorageNotFound,
    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),
    #[error("Encryption failed: {0}")]
    EncryptionError(String),
}

/// Where an entry's timestamps came from.
///
/// Two states, not three. An earlier draft distinguished "unsynced" from
/// "network-supplied", but the daemon cannot tell whether the system clock was
/// set by NITZ or left at its power-on default — no code path observes this. A
/// distinction the code cannot make must not appear in the data model.
#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum TimeSource {
    /// No human has set the offset. Timestamps come from the device clock,
    /// which on these devices is set by the network.
    #[default]
    Unverified,
    /// A human set the offset via POST /api/time-offset.
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Qmdl,
    Analysis,
    Gps,
    Summary,
}

impl FileKind {
    // List of all possible physical files on disk.
    pub const ALL: &'static [FileKind] = &[
        FileKind::Qmdl,
        FileKind::Analysis,
        FileKind::Gps,
        FileKind::Summary,
    ];

    pub fn get_filename(&self, entry_name: &str, qmdl_compressed: bool) -> String {
        match self {
            FileKind::Qmdl if qmdl_compressed => format!("{}.qmdl.gz", entry_name),
            FileKind::Qmdl => format!("{}.qmdl", entry_name),
            FileKind::Analysis => format!("{}.ndjson", entry_name),
            FileKind::Gps => format!("{}-gps.ndjson", entry_name),
            FileKind::Summary => format!("{}-summary.json", entry_name),
        }
    }

    pub fn get_filepath<P: AsRef<Path>>(
        &self,
        entry_name: &str,
        base_path: P,
        qmdl_compressed: bool,
    ) -> PathBuf {
        base_path
            .as_ref()
            .join(self.get_filename(entry_name, qmdl_compressed))
    }
}

impl Display for FileKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FileKind::Qmdl => write!(f, "QMDL"),
            FileKind::Analysis => write!(f, "analysis"),
            FileKind::Gps => write!(f, "GPS"),
            FileKind::Summary => write!(f, "summary"),
        }
    }
}

pub struct RecordingStore {
    pub path: PathBuf,
    pub manifest: Manifest,
    pub current_entry: Option<usize>, // index into manifest
}

#[derive(Deserialize, Serialize, Clone, PartialEq, Debug)]
pub struct Manifest {
    pub entries: Vec<ManifestEntry>,
}

/// The structure of an entry in the QMDL manifest table
#[derive(Deserialize, Serialize, Clone, PartialEq, Debug)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct ManifestEntry {
    /// The name of the entry
    pub name: String,
    /// The system time when recording began
    #[cfg_attr(feature = "apidocs", schema(value_type = String))]
    pub start_time: DateTime<Local>,
    /// The system time when the last message was recorded to the file
    #[cfg_attr(feature = "apidocs", schema(value_type = String))]
    pub last_message_time: Option<DateTime<Local>>,
    pub qmdl_size_bytes: usize,
    /// The rayhunter daemon version which generated the file
    pub rayhunter_version: Option<String>,
    /// The OS which created the file
    pub system_os: Option<String>,
    /// The architecture on which the OS was running
    pub arch: Option<String>,
    #[serde(default)]
    pub stop_reason: Option<String>,
    /// When the manifest was uploaded to a WebDAV server
    #[cfg_attr(feature = "apidocs", schema(value_type = String))]
    pub upload_time: Option<DateTime<Local>>,
    #[serde(default)]
    pub gps_mode: Option<GpsMode>,
    #[serde(default)]
    pub compressed: bool,
    /// Whether this entry's Qmdl and Gps files were encrypted to the
    /// configured age recipient and their plaintext removed.
    #[serde(default)]
    pub encrypted: bool,
    /// Provenance of this entry's timestamps.
    #[serde(default)]
    pub time_source: TimeSource,
}

impl ManifestEntry {
    fn new(gps_mode: GpsMode) -> Self {
        let now = rayhunter::clock::get_adjusted_now();
        let metadata = RuntimeMetadata::new();
        ManifestEntry {
            name: format!("{}", now.timestamp()),
            start_time: now,
            last_message_time: None,
            qmdl_size_bytes: 0,
            rayhunter_version: Some(metadata.rayhunter_version),
            system_os: Some(metadata.system_os),
            arch: Some(metadata.arch),
            stop_reason: None,
            upload_time: None,
            gps_mode: Some(gps_mode),
            compressed: true,
            encrypted: false,
            time_source: if rayhunter::clock::is_manually_set() {
                TimeSource::Manual
            } else {
                TimeSource::Unverified
            },
        }
    }

    pub fn get_filepath<P: AsRef<Path>>(&self, file_kind: FileKind, path: P) -> PathBuf {
        file_kind.get_filepath(&self.name, path, self.compressed)
    }
}

impl RecordingStore {
    // Returns whether a directory with a "manifest.toml" exists at the given
    // path (though doesn't check if that manifest is valid)
    pub async fn exists<P>(path: P) -> Result<bool, RecordingStoreError>
    where
        P: AsRef<Path>,
    {
        let manifest_path = path.as_ref().join("manifest.toml");
        let dir_exists = try_exists(path)
            .await
            .map_err(RecordingStoreError::OpenDirError)?;
        let manifest_exists = try_exists(manifest_path)
            .await
            .map_err(RecordingStoreError::ReadManifestError)?;
        Ok(dir_exists && manifest_exists)
    }

    // Loads an existing RecordingStore at the given path. Errors if no store exists,
    // or if it's malformed.
    pub async fn load<P>(path: P) -> Result<Self, RecordingStoreError>
    where
        P: AsRef<Path>,
    {
        let path: PathBuf = path.as_ref().to_path_buf();
        let manifest = RecordingStore::read_manifest(&path).await?;
        Ok(RecordingStore {
            path,
            manifest,
            current_entry: None,
        })
    }

    // Creates a new RecordingStore at the given path. This involves creating a dir
    // and writing an empty manifest.
    pub async fn create<P>(path: P) -> Result<Self, RecordingStoreError>
    where
        P: AsRef<Path>,
    {
        fs::create_dir_all(&path)
            .await
            .map_err(RecordingStoreError::OpenDirError)?;

        let mut store = RecordingStore {
            path: path.as_ref().to_owned(),
            manifest: Manifest {
                entries: Vec::new(),
            },
            current_entry: None,
        };

        store.write_manifest().await?;
        Ok(store)
    }

    // Does a best-effort attempt to recover the manifest from a directory of
    // QMDL files. We expect these files to be named like "<timestamp>.qmdl"
    // or "<timestamp>.qmdl.gz", and skip any files which don't match that
    // pattern.
    pub async fn recover<P>(path: P) -> Result<Self, RecordingStoreError>
    where
        P: AsRef<Path>,
    {
        let mut dir_entries = fs::read_dir(path.as_ref())
            .await
            .map_err(RecordingStoreError::OpenDirError)?;
        let mut manifest_entries = Vec::new();

        while let Some(entry) = dir_entries
            .next_entry()
            .await
            .map_err(RecordingStoreError::OpenDirError)?
        {
            let os_filename = entry.file_name();
            let Some(filename) = os_filename.to_str() else {
                continue;
            };

            let (stem, compressed) = if filename.ends_with(".qmdl") {
                (filename.trim_end_matches(".qmdl"), false)
            } else if filename.ends_with(".qmdl.gz") {
                (filename.trim_end_matches(".qmdl.gz"), true)
            } else {
                continue;
            };

            let Ok(start_timestamp) = stem.parse::<i64>() else {
                warn!("QMDL file has invalid name {os_filename:?}, skipping");
                continue;
            };

            let metadata = match entry.metadata().await {
                Ok(metadata) => metadata,
                Err(err) => {
                    warn!("failed to read QMDL file metadata: {err:?}, skipping");
                    continue;
                }
            };

            let Some(start_time) = DateTime::from_timestamp(start_timestamp, 0) else {
                warn!("QMDL filename {os_filename:?} gave an invalid timestamp, skipping");
                continue;
            };

            let Ok(last_message_time) = metadata.modified() else {
                warn!("failed to get modified time for QMDL file {os_filename:?}, skipping");
                continue;
            };

            info!("successfully recovered QMDL entry {os_filename:?}!");
            manifest_entries.push(ManifestEntry {
                name: stem.to_string(),
                compressed,
                start_time: start_time.into(),
                last_message_time: Some(last_message_time.into()),
                qmdl_size_bytes: metadata.size() as usize,
                rayhunter_version: None,
                system_os: None,
                arch: None,
                stop_reason: None,
                upload_time: None,
                gps_mode: None,
                // Recovery only scans for plaintext .qmdl/.qmdl.gz, so anything
                // it finds is by definition unencrypted.
                // ponytail: encrypted entries are invisible to recovery. If a
                // manifest is lost on a device using encrypt_to, the .age files
                // survive but must be reassociated by hand. Teach recover() the
                // .age suffix if that turns out to bite anyone.
                encrypted: false,
                // Recovered from filesystem mtimes, so provenance is unknown.
                time_source: TimeSource::Unverified,
            });
        }

        // sort chronologically
        manifest_entries.sort_by_key(|a| a.start_time);

        let mut store = RecordingStore {
            path: path.as_ref().to_path_buf(),
            manifest: Manifest {
                entries: manifest_entries,
            },
            current_entry: None,
        };
        store.write_manifest().await?;

        Ok(store)
    }

    async fn read_manifest<P>(path: P) -> Result<Manifest, RecordingStoreError>
    where
        P: AsRef<Path>,
    {
        let manifest_path = path.as_ref().join("manifest.toml");
        let file_contents = fs::read_to_string(&manifest_path)
            .await
            .map_err(RecordingStoreError::ReadManifestError)?;
        toml::from_str(&file_contents).map_err(RecordingStoreError::ParseManifestError)
    }

    // Closes the current entry (if needed), creates a new entry based on the
    // current time, and updates the manifest. Returns a tuple of the entry's
    // newly created QMDL file and analysis file.
    pub async fn new_entry(
        &mut self,
        gps_mode: GpsMode,
    ) -> Result<(File, File), RecordingStoreError> {
        // if we've already got an entry open, close it
        if self.current_entry.is_some() {
            self.close_current_entry().await?;
        }
        let new_entry = ManifestEntry::new(gps_mode);
        let qmdl_filepath = new_entry.get_filepath(FileKind::Qmdl, &self.path);
        let qmdl_file = File::create(&qmdl_filepath)
            .await
            .map_err(RecordingStoreError::CreateFileError)?;
        let analysis_filepath = new_entry.get_filepath(FileKind::Analysis, &self.path);
        let analysis_file = File::create(&analysis_filepath)
            .await
            .map_err(RecordingStoreError::CreateFileError)?;
        let gps_filepath = new_entry.get_filepath(FileKind::Gps, &self.path);
        File::create(&gps_filepath)
            .await
            .map_err(RecordingStoreError::CreateFileError)?;
        self.manifest.entries.push(new_entry);
        self.current_entry = Some(self.manifest.entries.len() - 1);
        self.write_manifest().await?;
        Ok((qmdl_file, analysis_file))
    }

    /// True when this entry's file of the given kind is stored as age
    /// ciphertext rather than plaintext. Callers that parse file contents
    /// (QMDL readers, PCAP conversion, re-analysis) must check this first.
    pub fn is_file_encrypted(&self, entry_index: usize, file_kind: FileKind) -> bool {
        let entry = &self.manifest.entries[entry_index];
        // Analysis and Summary are deliberately left plaintext by encrypt_entry.
        // The UI renders both while a capture is still recording, and it has no
        // decryption path. This is a real confidentiality trade: the summary
        // carries cell identities, TACs and SMS destinations in the clear
        // beside an encrypted QMDL. Documented in doc/configuration.md.
        entry.encrypted && !matches!(file_kind, FileKind::Analysis | FileKind::Summary)
    }

    pub async fn open_file(
        &self,
        entry_index: usize,
        file_kind: FileKind,
    ) -> Result<Option<File>, RecordingStoreError> {
        let entry = &self.manifest.entries[entry_index];
        let plaintext = file_kind.get_filepath(&entry.name, &self.path, entry.compressed);
        let filepath = if self.is_file_encrypted(entry_index, file_kind) {
            age_path(&plaintext)
        } else {
            plaintext
        };

        match File::open(&filepath).await {
            Ok(file) => Ok(Some(file)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(RecordingStoreError::ReadFileError(e)),
        }
    }

    pub async fn open_entry_gps_for_append(
        &self,
        entry_index: usize,
    ) -> Result<Option<File>, RecordingStoreError> {
        let entry = &self.manifest.entries[entry_index];
        match OpenOptions::new()
            .create(true)
            .append(true)
            .open(entry.get_filepath(FileKind::Gps, &self.path))
            .await
        {
            Ok(file) => Ok(Some(file)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(RecordingStoreError::CreateFileError(e)),
        }
    }

    pub async fn clear_and_open_entry_analysis(
        &mut self,
        entry_index: usize,
    ) -> Result<File, RecordingStoreError> {
        let entry = &self.manifest.entries[entry_index];
        let file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(entry.get_filepath(FileKind::Analysis, &self.path))
            .await
            .map_err(RecordingStoreError::ReadFileError)?;
        Ok(file)
    }

    // Unsets the current entry
    pub async fn close_current_entry(&mut self) -> Result<(), RecordingStoreError> {
        match self.current_entry {
            Some(_) => {
                self.current_entry = None;
                Ok(())
            }
            None => Err(RecordingStoreError::NoCurrentEntry),
        }
    }

    // Sets the current entry's size and updates the last_message_time to now, updating the manifest
    pub async fn update_current_entry_qmdl_size(
        &mut self,
        size_bytes: usize,
    ) -> Result<(), RecordingStoreError> {
        let Some(entry_index) = self.current_entry else {
            return Err(RecordingStoreError::NoCurrentEntry);
        };
        self.manifest.entries[entry_index].qmdl_size_bytes = size_bytes;
        self.manifest.entries[entry_index].last_message_time =
            Some(rayhunter::clock::get_adjusted_now());
        self.write_manifest().await
    }

    async fn write_manifest(&mut self) -> Result<(), RecordingStoreError> {
        // we don't technically need a mutable reference to `self` here, but it
        // does prevent multiple concurrent writes across different threads
        let tmp_path = self.path.join("manifest.toml.new");
        let mut manifest_tmp_file = File::create(&tmp_path)
            .await
            .map_err(RecordingStoreError::WriteManifestError)?;

        let manifest_contents =
            toml::to_string_pretty(&self.manifest).expect("failed to serialize manifest");
        manifest_tmp_file
            .write_all(manifest_contents.as_bytes())
            .await
            .map_err(RecordingStoreError::WriteManifestError)?;

        fs::rename(tmp_path, self.path.join("manifest.toml"))
            .await
            .map_err(RecordingStoreError::WriteManifestError)?;

        Ok(())
    }

    pub fn get_next_unuploaded_entry(&self, min_age: TimeDelta) -> Option<String> {
        let now = rayhunter::clock::get_adjusted_now();
        self.manifest
            .entries
            .iter()
            .filter_map(|entry| {
                if self.is_current_entry(&entry.name) || entry.upload_time.is_some() {
                    return None;
                }
                let age = now - entry.last_message_time.unwrap_or(entry.start_time);

                (age > min_age).then_some((&entry.name, age))
            })
            .max_by_key(|(_, age)| *age)
            .map(|(name, _)| name.clone())
    }

    // Finds an entry by filename
    pub fn entry_for_name(&self, name: &str) -> Option<(usize, &ManifestEntry)> {
        let entry_index = self
            .manifest
            .entries
            .iter()
            .position(|entry| entry.name == name)?;
        Some((entry_index, &self.manifest.entries[entry_index]))
    }

    /// Path to an entry's summary sidecar.
    ///
    /// `AnalysisWriter` needs the pathname for its `.tmp`-then-rename write, and
    /// it is constructed from an already-open `File` with no path attached.
    pub fn summary_path(&self, entry_index: usize) -> PathBuf {
        let entry = &self.manifest.entries[entry_index];
        FileKind::Summary.get_filepath(&entry.name, &self.path, entry.compressed)
    }

    pub fn get_current_entry(&self) -> Option<(usize, &ManifestEntry)> {
        let entry_index = self.current_entry?;
        Some((entry_index, &self.manifest.entries[entry_index]))
    }

    pub async fn set_current_stop_reason(
        &mut self,
        reason: String,
    ) -> Result<(), RecordingStoreError> {
        if let Some(idx) = self.current_entry {
            self.manifest.entries[idx].stop_reason = Some(reason);
            self.write_manifest().await?;
        }
        Ok(())
    }

    pub async fn mark_entry_as_uploaded(
        &mut self,
        name: &str,
        upload_time: DateTime<Local>,
    ) -> Result<(), RecordingStoreError> {
        let entry_index = self
            .manifest
            .entries
            .iter()
            .position(|entry| entry.name == name)
            .ok_or(RecordingStoreError::NoSuchEntryError)?;
        self.manifest.entries[entry_index].upload_time = Some(upload_time);
        self.write_manifest().await?;
        Ok(())
    }

    pub fn is_current_entry(&self, name: &str) -> bool {
        match self.current_entry {
            Some(idx) => match self.manifest.entries.get(idx) {
                Some(entry) => entry.name == name,
                None => false,
            },
            None => false,
        }
    }

    pub async fn delete_entry(&mut self, name: &str) -> Result<(), RecordingStoreError> {
        let entry_to_delete_idx = self
            .manifest
            .entries
            .iter()
            .position(|entry| entry.name == name)
            .ok_or(RecordingStoreError::NoSuchEntryError)?;
        match self.current_entry {
            Some(current_entry) if current_entry == entry_to_delete_idx => {
                self.close_current_entry().await?;
            }
            Some(current_entry) => {
                self.current_entry = Some(current_entry - 1);
            }
            None => {}
        };
        let entry_to_delete = self.manifest.entries.remove(entry_to_delete_idx);
        self.write_manifest().await?;

        for &file_kind in FileKind::ALL {
            let filepath = file_kind.get_filepath(
                &entry_to_delete.name,
                &self.path,
                entry_to_delete.compressed,
            );
            for path in [filepath.clone(), age_path(&filepath)] {
                shred_file(&path)
                    .await
                    .map_err(RecordingStoreError::DeleteFileError)?;
            }
        }
        Ok(())
    }

    /// Encrypts a closed entry's sensitive files to `recipient` and shreds
    /// their plaintext.
    ///
    /// FileKind::Analysis stays plaintext — it is what the user needs to read
    /// on the device, and it carries findings rather than the raw subscriber
    /// identifiers and location fixes in Qmdl and Gps.
    pub async fn encrypt_entry(
        &mut self,
        name: &str,
        recipient: &str,
    ) -> Result<(), RecordingStoreError> {
        const ENCRYPTED_KINDS: &[FileKind] = &[FileKind::Qmdl, FileKind::Gps];

        let (idx, entry) = self
            .entry_for_name(name)
            .ok_or(RecordingStoreError::NoSuchEntryError)?;
        if entry.encrypted {
            return Ok(());
        }
        let compressed = entry.compressed;

        for &kind in ENCRYPTED_KINDS {
            let path = kind.get_filepath(name, &self.path, compressed);
            if !path.exists() {
                continue;
            }
            let recipient = recipient.to_string();
            let path_for_task = path.clone();
            let encrypted = tokio::task::spawn_blocking(move || {
                crate::encryption::encrypt_file(&path_for_task, &recipient)
            })
            .await
            .map_err(|e| RecordingStoreError::EncryptionError(e.to_string()))?
            .map_err(|e| RecordingStoreError::EncryptionError(e.to_string()))?;

            debug_assert!(encrypted.exists());
            shred_file(&path)
                .await
                .map_err(RecordingStoreError::DeleteFileError)?;
        }

        self.manifest.entries[idx].encrypted = true;
        self.write_manifest().await
    }

    /// Deletes old entries to satisfy the configured retention limits.
    /// Returns the number of entries deleted.
    ///
    /// Both limits apply independently when both are set. The current entry is
    /// never pruned. Entries are removed oldest-first.
    pub async fn prune(
        &mut self,
        max_age_days: Option<u32>,
        max_total_mb: Option<u64>,
    ) -> Result<usize, RecordingStoreError> {
        if max_age_days.is_none() && max_total_mb.is_none() {
            return Ok(0);
        }

        let now = rayhunter::clock::get_adjusted_now();
        let mut deleted = 0;

        if let Some(days) = max_age_days {
            let cutoff = TimeDelta::days(i64::from(days));
            let stale: Vec<String> = self
                .manifest
                .entries
                .iter()
                .filter(|entry| !self.is_current_entry(&entry.name))
                .filter(|entry| now - entry.last_message_time.unwrap_or(entry.start_time) > cutoff)
                .map(|entry| entry.name.clone())
                .collect();
            for name in stale {
                self.delete_entry(&name).await?;
                deleted += 1;
            }
        }

        if let Some(max_mb) = max_total_mb {
            let max_bytes = max_mb.saturating_mul(1024 * 1024);
            loop {
                let total: u64 = self
                    .manifest
                    .entries
                    .iter()
                    .map(|entry| entry.qmdl_size_bytes as u64)
                    .sum();
                if total <= max_bytes {
                    break;
                }
                // Entries are appended in creation order, so the first
                // non-current entry is the oldest.
                let Some(name) = self
                    .manifest
                    .entries
                    .iter()
                    .find(|entry| !self.is_current_entry(&entry.name))
                    .map(|entry| entry.name.clone())
                else {
                    // Only the current entry remains; nothing left to prune.
                    break;
                };
                self.delete_entry(&name).await?;
                deleted += 1;
            }
        }

        Ok(deleted)
    }

    pub async fn delete_all_entries(&mut self) -> Result<(), RecordingStoreError> {
        if self.current_entry.is_some() {
            self.close_current_entry().await?;
        }

        let mut keep = Vec::new();

        'entries: for entry in &self.manifest.entries {
            for &file_kind in FileKind::ALL {
                let filepath = file_kind.get_filepath(&entry.name, &self.path, entry.compressed);
                for path in [filepath.clone(), age_path(&filepath)] {
                    if let Err(e) = shred_file(&path).await {
                        log::warn!("failed to remove {path:?}: {e:?}");
                        // Some error happened with deleting this entry, abort and go to the next one.
                        // Also *keep* the manifest entry.
                        keep.push(true);
                        continue 'entries;
                    }
                }
            }

            keep.push(false);
        }

        let mut keep_iter = keep.into_iter();
        self.manifest.entries.retain(|_| keep_iter.next().unwrap());
        self.write_manifest().await?;
        Ok(())
    }
}

/// Name of the file holding the persisted clock offset, inside the store dir.
const CLOCK_OFFSET_FILE: &str = "clock_offset";

/// Writes the clock offset so it survives a reboot.
pub async fn save_clock_offset(store_path: &Path, offset_seconds: i64) -> Result<(), io::Error> {
    tokio::fs::write(
        store_path.join(CLOCK_OFFSET_FILE),
        offset_seconds.to_string(),
    )
    .await
}

/// Reads a persisted clock offset from `<store>/clock_offset`.
///
/// Pure read: it does NOT apply the offset. `apply_saved_clock_offset` does
/// that. Keeping the parse free of the global side effect is what lets this be
/// tested without every other test in the binary inheriting a shifted clock.
///
/// A missing or corrupt file yields None and is never fatal — refusing to boot
/// because a timestamp hint is unreadable would be a worse failure.
pub async fn read_clock_offset(store_path: &Path) -> Option<i64> {
    let offset_path = store_path.join(CLOCK_OFFSET_FILE);
    let contents = match tokio::fs::read_to_string(&offset_path).await {
        Ok(contents) => contents,
        Err(e) if e.kind() == ErrorKind::NotFound => return None,
        Err(e) => {
            warn!("failed to read clock offset from {offset_path:?}: {e}");
            return None;
        }
    };
    match contents.trim().parse::<i64>() {
        Ok(seconds) => Some(seconds),
        Err(e) => {
            warn!("ignoring unparseable clock offset in {offset_path:?}: {e}");
            None
        }
    }
}

/// Restores a persisted clock offset at boot.
///
/// These devices have no RTC, so without this the offset resets to zero on
/// every reboot and timestamps silently fall back to network-supplied time.
pub async fn apply_saved_clock_offset(store_path: &Path) {
    if let Some(seconds) = read_clock_offset(store_path).await {
        rayhunter::clock::set_offset(TimeDelta::seconds(seconds));
        info!("restored clock offset of {seconds}s");
    }
}

/// The age-encrypted sibling of a plaintext path: `foo.qmdl` -> `foo.qmdl.age`.
pub fn age_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".age");
    PathBuf::from(p)
}

async fn remove_file_if_exists(path: &Path) -> Result<(), io::Error> {
    match tokio::fs::remove_file(path).await {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        res => res,
    }
}

/// Overwrites a file with zeros before unlinking it.
///
/// ponytail: single-pass zero overwrite, not a secure erase. These devices use
/// flash with wear-leveling, so the controller may never overwrite the physical
/// pages backing the file and the original blocks can survive. This raises the
/// cost of casual recovery and nothing more. The honest fix is not writing the
/// plaintext in the first place — see `encrypt_to` in the config, which is why
/// that option exists.
async fn shred_file(path: &Path) -> Result<(), io::Error> {
    let len = match tokio::fs::metadata(path).await {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    if len > 0 {
        let mut file = OpenOptions::new().write(true).open(path).await?;
        let zeros = vec![0u8; 64 * 1024];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = std::cmp::min(remaining, zeros.len() as u64) as usize;
            file.write_all(&zeros[..chunk]).await?;
            remaining -= chunk as u64;
        }
        file.flush().await?;
        file.sync_all().await?;
    }

    remove_file_if_exists(path).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::{Builder, TempDir};

    fn make_temp_dir() -> TempDir {
        Builder::new().prefix("qmdl_store_test").tempdir().unwrap()
    }

    #[tokio::test]
    async fn test_load_from_empty_dir() {
        let dir = make_temp_dir();
        assert!(!RecordingStore::exists(dir.path()).await.unwrap());
        let _created_store = RecordingStore::create(dir.path()).await.unwrap();
        assert!(RecordingStore::exists(dir.path()).await.unwrap());
        let loaded_store = RecordingStore::load(dir.path()).await.unwrap();
        assert_eq!(loaded_store.manifest.entries.len(), 0);
    }

    #[tokio::test]
    async fn test_creating_updating_and_closing_entries() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        let _ = store.new_entry(GpsMode::Disabled).await.unwrap();
        let entry_index = store.current_entry.unwrap();
        assert_eq!(
            RecordingStore::read_manifest(dir.path()).await.unwrap(),
            store.manifest
        );
        assert!(
            store.manifest.entries[entry_index]
                .last_message_time
                .is_none()
        );

        store.update_current_entry_qmdl_size(1000).await.unwrap();
        let (entry_index, entry) = store
            .entry_for_name(&store.manifest.entries[entry_index].name)
            .unwrap();
        assert!(entry.last_message_time.is_some());
        assert_eq!(store.manifest.entries[entry_index].qmdl_size_bytes, 1000);
        assert_eq!(
            RecordingStore::read_manifest(dir.path()).await.unwrap(),
            store.manifest
        );

        store.close_current_entry().await.unwrap();
        assert!(matches!(
            store.close_current_entry().await,
            Err(RecordingStoreError::NoCurrentEntry)
        ));
    }

    #[tokio::test]
    async fn test_create_on_existing_store() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        let _ = store.new_entry(GpsMode::Disabled).await.unwrap();
        store.update_current_entry_qmdl_size(1000).await.unwrap();
        let store = RecordingStore::create(dir.path()).await.unwrap();
        assert_eq!(store.manifest.entries.len(), 0);
    }

    #[tokio::test]
    async fn test_repeated_new_entries() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        let _ = store.new_entry(GpsMode::Disabled).await.unwrap();
        let entry_index = store.current_entry.unwrap();
        let _ = store.new_entry(GpsMode::Disabled).await.unwrap();
        let new_entry_index = store.current_entry.unwrap();
        assert_ne!(entry_index, new_entry_index);
        assert_eq!(store.manifest.entries.len(), 2);
    }

    #[tokio::test]
    async fn test_delete_all_entries() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        let _ = store.new_entry(GpsMode::Disabled).await.unwrap();
        assert!(store.current_entry.is_some());

        store.delete_all_entries().await.unwrap();
        assert!(store.current_entry.is_none());

        // regression test: deleting all entries should also work when there's no current
        // recording.
        store.delete_all_entries().await.unwrap();
        assert!(store.current_entry.is_none());
    }

    #[tokio::test]
    async fn test_mark_entry_as_uploaded_sets_time_and_persists() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        let _ = store.new_entry(GpsMode::Disabled).await.unwrap();
        let name = store.manifest.entries[0].name.clone();
        store.close_current_entry().await.unwrap();

        let upload_time = Local::now();
        store
            .mark_entry_as_uploaded(&name, upload_time)
            .await
            .unwrap();
        assert_eq!(store.manifest.entries[0].upload_time, Some(upload_time));

        let reloaded = RecordingStore::load(dir.path()).await.unwrap();
        assert_eq!(reloaded.manifest.entries[0].upload_time, Some(upload_time));
    }

    #[tokio::test]
    async fn test_mark_entry_as_uploaded_missing_entry() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        assert!(matches!(
            store.mark_entry_as_uploaded("nope", Local::now()).await,
            Err(RecordingStoreError::NoSuchEntryError)
        ));
    }

    #[tokio::test]
    async fn test_get_next_unuploaded_entry() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();

        for _ in 0..3 {
            let _ = store.new_entry(GpsMode::Disabled).await.unwrap();
        }

        store.manifest.entries[0].name = "entry-0".to_owned();
        store.manifest.entries[0].start_time = Local::now() - TimeDelta::seconds(10);
        store.manifest.entries[0].last_message_time = None;

        store.manifest.entries[1].name = "entry-1".to_owned();
        store.manifest.entries[1].start_time = Local::now() - TimeDelta::seconds(10);
        store.manifest.entries[1].last_message_time = Some(Local::now() - TimeDelta::seconds(5));

        store.manifest.entries[2].name = "entry-2".to_owned();
        store.manifest.entries[2].start_time = Local::now() - TimeDelta::seconds(10);
        store.manifest.entries[2].last_message_time = Some(Local::now() - TimeDelta::seconds(1));

        assert_eq!(
            store.get_next_unuploaded_entry(TimeDelta::seconds(3600)),
            None,
        );

        assert_eq!(
            store.get_next_unuploaded_entry(TimeDelta::seconds(3)),
            Some("entry-0".to_owned())
        );
        store
            .mark_entry_as_uploaded("entry-0", Local::now())
            .await
            .unwrap();
        assert_eq!(
            store.get_next_unuploaded_entry(TimeDelta::seconds(3)),
            Some("entry-1".to_owned())
        );
        store
            .mark_entry_as_uploaded("entry-1", Local::now())
            .await
            .unwrap();
        assert_eq!(store.get_next_unuploaded_entry(TimeDelta::seconds(3)), None);
    }

    #[tokio::test]
    async fn test_prune_by_age_removes_only_old_entries() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();

        store.new_entry(GpsMode::Disabled).await.unwrap();
        store.close_current_entry().await.unwrap();
        store.new_entry(GpsMode::Disabled).await.unwrap();
        store.close_current_entry().await.unwrap();

        // Backdate the first entry by 10 days.
        store.manifest.entries[0].start_time =
            rayhunter::clock::get_adjusted_now() - TimeDelta::days(10);
        store.manifest.entries[0].last_message_time = Some(store.manifest.entries[0].start_time);

        let deleted = store.prune(Some(7), None).await.unwrap();
        assert_eq!(deleted, 1, "exactly the 10-day-old entry should be pruned");
        assert_eq!(store.manifest.entries.len(), 1);
    }

    #[tokio::test]
    async fn test_prune_by_size_removes_oldest_first() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();

        for _ in 0..3 {
            store.new_entry(GpsMode::Disabled).await.unwrap();
            store.close_current_entry().await.unwrap();
        }
        // ManifestEntry::new names entries by whole-second timestamp, so three
        // entries created in one tick collide on name. Rename them here so the
        // test can tell them apart. See test_entry_names_collide_within_a_second.
        for (i, entry) in store.manifest.entries.iter_mut().enumerate() {
            entry.name = format!("entry{i}");
            // 4 MB each, 12 MB total.
            entry.qmdl_size_bytes = 4 * 1024 * 1024;
        }
        let oldest = store.manifest.entries[0].name.clone();
        let newest = store.manifest.entries[2].name.clone();

        let deleted = store.prune(None, Some(9)).await.unwrap();
        assert_eq!(deleted, 1, "one 4MB entry brings 12MB under the 9MB cap");
        assert!(
            !store.manifest.entries.iter().any(|e| e.name == oldest),
            "the oldest entry should have been pruned first",
        );
        assert!(
            store.manifest.entries.iter().any(|e| e.name == newest),
            "the newest entry must survive",
        );
    }

    #[tokio::test]
    async fn test_prune_never_deletes_the_current_entry() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        store.new_entry(GpsMode::Disabled).await.unwrap();

        store.manifest.entries[0].start_time =
            rayhunter::clock::get_adjusted_now() - TimeDelta::days(365);
        store.manifest.entries[0].last_message_time = Some(store.manifest.entries[0].start_time);

        let deleted = store.prune(Some(1), Some(1)).await.unwrap();
        assert_eq!(deleted, 0, "the in-progress recording must never be pruned");
        assert_eq!(store.manifest.entries.len(), 1);
    }

    /// Documents a pre-existing bug found while adding pruning.
    ///
    /// ManifestEntry::new derives the entry name from a whole-second timestamp
    /// and new_entry does not check for collisions. Two recordings started in
    /// the same second therefore share a name AND all their filenames, so the
    /// second entry's File::create truncates the first entry's capture.
    /// entry_for_name and delete_entry also resolve to whichever comes first.
    ///
    /// This test asserts the buggy behavior so the bug is captured rather than
    /// forgotten. When it is fixed, invert these assertions.
    #[tokio::test]
    async fn test_entry_names_collide_within_a_second() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        store.new_entry(GpsMode::Disabled).await.unwrap();
        store.new_entry(GpsMode::Disabled).await.unwrap();

        assert_eq!(store.manifest.entries.len(), 2);
        assert_eq!(
            store.manifest.entries[0].name, store.manifest.entries[1].name,
            "BUG: entries created in the same second collide on name, so they \
             share files on disk and the second truncates the first",
        );
    }

    #[tokio::test]
    async fn test_prune_with_no_limits_is_a_no_op() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        store.new_entry(GpsMode::Disabled).await.unwrap();
        store.close_current_entry().await.unwrap();

        let deleted = store.prune(None, None).await.unwrap();
        assert_eq!(deleted, 0, "unconfigured pruning must not delete anything");
    }

    #[tokio::test]
    async fn test_shred_file_removes_the_file() {
        let dir = make_temp_dir();
        let path = dir.path().join("secret.qmdl");
        tokio::fs::write(&path, vec![0xAAu8; 4096]).await.unwrap();

        shred_file(&path).await.unwrap();
        assert!(!path.exists(), "shred_file must unlink the file");
    }

    #[tokio::test]
    async fn test_shred_file_is_ok_when_absent() {
        let dir = make_temp_dir();
        shred_file(&dir.path().join("nope.qmdl")).await.unwrap();
    }

    #[test]
    fn summary_filename() {
        assert_eq!(
            FileKind::Summary.get_filename("1786539497", false),
            "1786539497-summary.json"
        );
    }

    #[test]
    fn summary_is_in_all_kinds() {
        assert!(FileKind::ALL.contains(&FileKind::Summary));
    }

    /// Creates a store with one closed entry whose Qmdl and Gps files are
    /// encrypted to a freshly generated recipient, modeled on
    /// `test_encrypt_entry_encrypts_capture_and_gps_but_not_analysis` below.
    /// The Summary sidecar is written directly, since nothing in this crate
    /// produces one yet.
    async fn test_store_with_encrypted_entry() -> (RecordingStore, TempDir) {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        store.new_entry(GpsMode::Disabled).await.unwrap();
        let name = store.manifest.entries[0].name.clone();
        let compressed = store.manifest.entries[0].compressed;
        store.close_current_entry().await.unwrap();

        let summary = FileKind::Summary.get_filepath(&name, dir.path(), compressed);
        tokio::fs::write(&summary, b"{}").await.unwrap();

        let identity = age::x25519::Identity::generate();
        store
            .encrypt_entry(&name, &identity.to_public().to_string())
            .await
            .unwrap();

        (store, dir)
    }

    #[tokio::test]
    async fn summary_is_never_treated_as_encrypted() {
        // is_file_encrypted assumes every kind except Analysis is encrypted, but
        // encrypt_entry only encrypts Qmdl and Gps. Without this, open_file looks
        // for a -summary.json.age that was never written.
        let (store, _dir) = test_store_with_encrypted_entry().await;
        assert!(!store.is_file_encrypted(0, FileKind::Summary));
        assert!(
            store
                .open_file(0, FileKind::Summary)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn test_encrypt_entry_encrypts_capture_and_gps_but_not_analysis() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        store.new_entry(GpsMode::Disabled).await.unwrap();
        let name = store.manifest.entries[0].name.clone();
        let compressed = store.manifest.entries[0].compressed;
        store.close_current_entry().await.unwrap();

        let qmdl = FileKind::Qmdl.get_filepath(&name, dir.path(), compressed);
        let gps = FileKind::Gps.get_filepath(&name, dir.path(), compressed);
        let analysis = FileKind::Analysis.get_filepath(&name, dir.path(), compressed);
        tokio::fs::write(&qmdl, b"imsi bytes").await.unwrap();
        tokio::fs::write(&gps, b"lat lon").await.unwrap();
        tokio::fs::write(&analysis, b"findings").await.unwrap();

        let identity = age::x25519::Identity::generate();
        store
            .encrypt_entry(&name, &identity.to_public().to_string())
            .await
            .unwrap();

        assert!(!qmdl.exists(), "plaintext capture must be shredded");
        assert!(!gps.exists(), "plaintext GPS trace must be shredded");
        assert!(
            analysis.exists(),
            "the analysis report must stay readable on-device",
        );
        assert_eq!(
            tokio::fs::read(&analysis).await.unwrap(),
            b"findings",
            "the analysis report must be left untouched",
        );

        let qmdl_age = PathBuf::from({
            let mut p = qmdl.as_os_str().to_owned();
            p.push(".age");
            p
        });
        assert!(qmdl_age.exists(), "ciphertext must exist at .age");
        assert!(store.manifest.entries[0].encrypted);
    }

    /// The spec requires that a failed encryption leave the capture intact.
    /// Losing a recording because encryption failed would be worse than
    /// leaving it readable.
    #[tokio::test]
    async fn test_failed_encryption_preserves_plaintext_and_flag() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        store.new_entry(GpsMode::Disabled).await.unwrap();
        let name = store.manifest.entries[0].name.clone();
        let compressed = store.manifest.entries[0].compressed;
        store.close_current_entry().await.unwrap();

        let qmdl = FileKind::Qmdl.get_filepath(&name, dir.path(), compressed);
        tokio::fs::write(&qmdl, b"capture bytes").await.unwrap();

        let res = store.encrypt_entry(&name, "not-an-age-key").await;
        assert!(res.is_err(), "a malformed recipient must fail loudly");
        assert!(
            qmdl.exists(),
            "a failed encryption must not destroy the capture",
        );
        assert_eq!(tokio::fs::read(&qmdl).await.unwrap(), b"capture bytes");
        assert!(
            !store.manifest.entries[0].encrypted,
            "a failed encryption must leave encrypted: false",
        );
    }

    #[tokio::test]
    async fn test_read_clock_offset_round_trips() {
        let dir = make_temp_dir();
        save_clock_offset(dir.path(), -3600).await.unwrap();
        assert_eq!(read_clock_offset(dir.path()).await, Some(-3600));
    }

    #[tokio::test]
    async fn test_read_clock_offset_ignores_a_corrupt_file() {
        let dir = make_temp_dir();
        tokio::fs::write(dir.path().join("clock_offset"), "not a number")
            .await
            .unwrap();
        assert_eq!(
            read_clock_offset(dir.path()).await,
            None,
            "a corrupt offset file must be ignored, not fatal",
        );
    }

    #[tokio::test]
    async fn test_read_clock_offset_is_none_when_absent() {
        let dir = make_temp_dir();
        assert_eq!(read_clock_offset(dir.path()).await, None);
    }

    /// Reads the live flag rather than asserting a fixed value: the clock is
    /// process-global and sibling tests in this binary may have set it.
    #[tokio::test]
    async fn test_new_entry_records_time_source() {
        let dir = make_temp_dir();
        let mut store = RecordingStore::create(dir.path()).await.unwrap();
        store.new_entry(GpsMode::Disabled).await.unwrap();

        let expected = if rayhunter::clock::is_manually_set() {
            TimeSource::Manual
        } else {
            TimeSource::Unverified
        };
        assert_eq!(store.manifest.entries[0].time_source, expected);
    }
}
