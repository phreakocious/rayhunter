export interface SystemStats {
    disk_stats: DiskStats;
    memory_stats: MemoryStats;
    runtime_metadata: RuntimeMetadata;
    battery_status?: BatteryStatus;
    /** [log_code, count] for diag frames captured but never analyzed. */
    dropped_log_types: [number, number][];
}

export interface RuntimeMetadata {
    rayhunter_version: string;
    system_os: string;
    arch: string;
}

export interface DiskStats {
    partition: string;
    total_size: string;
    used_size: string;
    available_size: string;
    used_percent: string;
    mounted_on: string;
    available_bytes?: number;
}

export interface MemoryStats {
    total: string;
    used: string;
    free: string;
}

export interface BatteryStatus {
    level: number;
    is_plugged_in: boolean;
}
