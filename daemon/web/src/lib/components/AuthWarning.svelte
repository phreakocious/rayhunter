<script lang="ts">
    import type { Config } from '$lib/utils.svelte';

    let { config, onconfigure }: { config: Config | null; onconfigure: () => void } = $props();

    // GET /api/config reports auth_username only when auth is actually being
    // enforced (see get_config), so an empty one means no password prompt.
    const unauthenticated = $derived(
        config !== null && (config.auth_username === null || config.auth_username === '')
    );
</script>

{#if unauthenticated}
    <div
        role="alert"
        class="bg-red-100 border-red-400 drop-shadow-sm p-4 flex flex-col gap-2 border rounded-md"
    >
        <span class="text-xl font-bold flex flex-row items-center gap-2 text-red-700">
            <svg
                class="w-6 h-6 text-red-600"
                aria-hidden="true"
                xmlns="http://www.w3.org/2000/svg"
                width="24"
                height="24"
                fill="currentColor"
                viewBox="0 0 24 24"
            >
                <path
                    fill-rule="evenodd"
                    d="M2 12C2 6.477 6.477 2 12 2s10 4.477 10 10-4.477 10-10 10S2 17.523 2 12Zm9.008-3.018a1.502 1.502 0 0 1 2.522 1.159v.024a1.44 1.44 0 0 1-1.493 1.418 1 1 0 0 0-1.037.999V13a1 1 0 1 0 2 0v-.539a3.44 3.44 0 0 0 2.529-3.256 3.502 3.502 0 0 0-7-.255 1 1 0 0 0 2 .076c.014-.398.187-.774.48-1.044ZM12 17a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z"
                    clip-rule="evenodd"
                />
            </svg>
            This Rayhunter is unauthenticated
        </span>
        <p>
            Anyone on this network can read your captures and change your configuration. Your
            captures contain subscriber identifiers (IMSI, IMEI) and, if GPS is enabled, a location
            trail.
        </p>
        <p>
            Set a username and password under <strong>Web UI Access</strong> in the configuration to require
            a password.
        </p>
        <div>
            <button
                type="button"
                onclick={onconfigure}
                class="bg-red-700 hover:bg-red-800 text-white font-bold py-2 px-4 rounded-md"
            >
                Set a password
            </button>
        </div>
    </div>
{/if}
