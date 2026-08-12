import { describe, it, expect, afterEach, vi } from 'vitest';
import {
    AnalysisRowType,
    parse_finished_report,
    get_summary,
    coverage_counts,
    type AnalyzerMetadata,
} from './analysis.svelte';
import { type NewlineDeliminatedJson } from './ndjson';

/**
 * Stubs the global fetch for exactly one call. There's no fetch-mocking
 * dependency in this project (no fetchMock/vitest-fetch-mock), so this
 * builds directly on vitest's vi.stubGlobal and the platform Response type,
 * mirroring how get_summary itself does a raw fetch() rather than going
 * through req().
 */
function mock_fetch_once(body: string, status = 200) {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(new Response(body, { status })));
}

const SAMPLE_V2_REPORT_NDJSON: NewlineDeliminatedJson = [
    {
        analyzers: [
            {
                name: 'Analyzer 1',
                description: 'A first analyzer',
                version: 2,
            },
            {
                name: 'Analyzer 2',
                description: 'A second analyzer',
                version: 2,
            },
        ],
        report_version: 2,
    },
    {
        skipped_message_reason: 'The reason why the message was skipped',
    },
    {
        packet_timestamp: '2024-08-19T03:33:54.318Z',
        events: [
            null,
            {
                event_type: 'Low',
                message: 'Something nasty happened',
            },
        ],
    },
];

describe('analysis report parsing', () => {
    it('parses v2 example analysis', () => {
        const report = parse_finished_report(SAMPLE_V2_REPORT_NDJSON);
        expect(report.metadata.report_version).toEqual(2);
        expect(report.metadata.analyzers).toEqual([
            {
                name: 'Analyzer 1',
                description: 'A first analyzer',
                version: 2,
            },
            {
                name: 'Analyzer 2',
                description: 'A second analyzer',
                version: 2,
            },
        ]);
        expect(report.rows).toHaveLength(2);
        expect(report.rows[0].type).toBe(AnalysisRowType.Skipped);
        if (report.rows[1].type === AnalysisRowType.Analysis) {
            const row = report.rows[1];
            expect(row.events).toHaveLength(2);
            expect(row.events[0]).toBeNull();
            const event = row.events[1];
            const expected_timestamp = new Date('2024-08-19T03:33:54.318Z');
            expect(row.packet_timestamp.getTime()).toEqual(expected_timestamp.getTime());
            expect(event!.event_type).toEqual('Low');
        } else {
            throw 'wrong row type';
        }
    });
});

describe('get_summary', () => {
    afterEach(() => {
        vi.unstubAllGlobals();
    });

    it('maps 404 to undefined', async () => {
        mock_fetch_once('', 404);
        expect(await get_summary('nope')).toBeUndefined();
    });

    it('parses a summary body', async () => {
        mock_fetch_once(
            JSON.stringify({
                messages: { SecurityModeCommand: 9 },
                uplink_messages: 118,
                downlink_messages: 334,
                unknown_direction_messages: 0,
                cells: [],
                mo_sms: [],
                cell_observations_dropped: 0,
                mo_sms_dropped: 0,
            })
        );
        const s = await get_summary('1786539497');
        if (typeof s !== 'object' || s === undefined) {
            throw new Error(`expected a parsed CaptureSummary, got ${JSON.stringify(s)}`);
        }
        expect(s.messages['SecurityModeCommand']).toBe(9);
        expect(s.uplink_messages).toBe(118);
    });

    it('surfaces a malformed body as a string, not a throw', async () => {
        mock_fetch_once('not json');
        await expect(get_summary('x')).resolves.toEqual(expect.any(String));
    });
});

describe('coverage join', () => {
    it('renders a declared input with no observations as zero', () => {
        const analyzers: AnalyzerMetadata[] = [
            {
                name: 'Timing Advance Collapse',
                description: '',
                version: 1,
                inputs: ['LtePhyTiming'],
            },
        ];
        const counts = coverage_counts(analyzers, { SecurityModeCommand: 9 });
        expect(counts['Timing Advance Collapse']).toBe(0);
    });

    it('omits a count for an analyzer that declares no inputs', () => {
        const analyzers: AnalyzerMetadata[] = [
            { name: 'Diagnostic', description: '', version: 1, inputs: [] },
        ];
        const counts = coverage_counts(analyzers, { SecurityModeCommand: 9 });
        expect(counts['Diagnostic']).toBeUndefined();
    });

    it('omits counts entirely for v2 metadata with no inputs field', () => {
        const analyzers: AnalyzerMetadata[] = [
            { name: 'Null Cipher', description: '', version: 1 },
        ];
        const counts = coverage_counts(analyzers, { SecurityModeCommand: 9 });
        expect(counts['Null Cipher']).toBeUndefined();
    });

    it('sums multiple declared inputs', () => {
        const analyzers: AnalyzerMetadata[] = [
            {
                name: 'Null Cipher',
                description: '',
                version: 1,
                inputs: ['SecurityModeCommand', 'RRCConnectionReconfiguration'],
            },
        ];
        const counts = coverage_counts(analyzers, {
            SecurityModeCommand: 9,
            RRCConnectionReconfiguration: 4,
        });
        expect(counts['Null Cipher']).toBe(13);
    });
});
