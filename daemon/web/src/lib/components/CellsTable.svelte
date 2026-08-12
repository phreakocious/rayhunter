<script lang="ts">
    import type { CellObservation } from '$lib/analysis.svelte';
    let { cells, dropped }: { cells: CellObservation[]; dropped: number } = $props();

    // The date is not decoration: these devices have no RTC, their clock is
    // often `unverified`, and a capture can cross midnight. A bare time makes a
    // 1980 timestamp look plausible.
    const time_formatter = new Intl.DateTimeFormat(undefined, {
        dateStyle: 'short',
        timeStyle: 'medium',
    });
    const fmt = (iso: string) => time_formatter.format(new Date(iso));
    const hex4 = (n: number) => n.toString(16).padStart(4, '0');
</script>

{#if cells.length > 0}
    <div>
        <p class="text-lg underline">Cells Observed</p>
        <div class="overflow-x-auto">
            <table class="table-auto text-sm">
                <thead>
                    <tr class="text-left">
                        <th class="pr-4">EARFCN</th>
                        <th class="pr-4">PLMN</th>
                        <th class="pr-4">TAC</th>
                        <th class="pr-4">eNodeB</th>
                        <th class="pr-4">Cell</th>
                        <th class="pr-4">Band</th>
                        <th class="pr-4">First seen</th>
                        <th class="pr-4">Last seen</th>
                        <th class="pr-4">SIB1s</th>
                    </tr>
                </thead>
                <tbody>
                    {#each cells as cell}
                        <tr>
                            <td class="pr-4">{cell.arfcn ?? '—'}</td>
                            <td class="pr-4">{cell.plmns.join(', ')}</td>
                            <td class="pr-4">0x{hex4(cell.tac)}</td>
                            <td class="pr-4">{cell.eci >>> 8}</td>
                            <td class="pr-4">{cell.eci & 0xff}</td>
                            <td class="pr-4">{cell.band ?? '—'}</td>
                            <td class="pr-4">{fmt(cell.first_seen)}</td>
                            <td class="pr-4">{fmt(cell.last_seen)}</td>
                            <td class="pr-4">{cell.sib1_count.toLocaleString()}</td>
                        </tr>
                    {/each}
                </tbody>
            </table>
        </div>
        {#if dropped > 0}
            <p class="text-sm text-amber-700">
                Cap reached — {dropped.toLocaleString()} further cell observations not recorded.
            </p>
        {/if}
    </div>
{/if}
