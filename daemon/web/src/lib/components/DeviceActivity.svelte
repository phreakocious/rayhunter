<script lang="ts">
    import type { MoSms } from '$lib/analysis.svelte';
    let { sms, dropped }: { sms: MoSms[]; dropped: number } = $props();

    // Date included deliberately: see the same note in CellsTable.svelte.
    const time_formatter = new Intl.DateTimeFormat(undefined, {
        dateStyle: 'short',
        timeStyle: 'medium',
    });
    const fmt = (iso: string) => time_formatter.format(new Date(iso));
</script>

{#if sms.length > 0}
    <div>
        <p class="text-lg underline">Device-Originated Activity</p>
        <p class="text-sm text-gray-600">
            Messages your device sent. Every heuristic above looks for an inbound attack; this is
            outbound.
        </p>
        <div class="overflow-x-auto">
            <table class="table-auto text-sm">
                <thead>
                    <tr class="text-left">
                        <th class="pr-4">Time</th>
                        <th class="pr-4">Destination</th>
                        <th class="pr-4">SMSC</th>
                        <th class="pr-4">Bytes</th>
                        <th class="pr-4">Outcome</th>
                    </tr>
                </thead>
                <tbody>
                    {#each sms as m}
                        <tr>
                            <td class="pr-4">{fmt(m.timestamp)}</td>
                            <td class="pr-4">{m.destination ?? 'unparsed'}</td>
                            <td class="pr-4">{m.smsc ?? 'unparsed'}</td>
                            <td class="pr-4">{m.user_data_len ?? '—'}</td>
                            <td class="pr-4">
                                {#if m.outcome === null}
                                    <span class="text-gray-600">No reply seen</span>
                                {:else if m.outcome === 'Ack'}
                                    <span class="text-gray-700">Delivered to SMSC</span>
                                {:else}
                                    <span class="text-amber-700">
                                        Rejected: cause {m.outcome.Error.cause}
                                        ({m.outcome.Error.text})
                                    </span>
                                {/if}
                            </td>
                        </tr>
                    {/each}
                </tbody>
            </table>
        </div>
        {#if dropped > 0}
            <p class="text-sm text-amber-700">
                Cap reached — {dropped.toLocaleString()} further messages not recorded.
            </p>
        {/if}
    </div>
{/if}
