// wifiscan — pure, framework-free core (channel plan, congestion model, sorting,
// text layout). Deliberately free of CoreWLAN/CoreLocation so it compiles and
// unit-tests standalone with plain `swiftc` (see Tests/CoreTests.swift / `make
// test`). main.swift holds everything that touches the system frameworks, the
// TUI, the out-of-process scan helper, and the entrypoint.

import Foundation

// MARK: - Model

/// Decoded Wi-Fi Protected Setup (WPS) TLV attributes from Vendor IE 221 (00:50:F2:04).
struct WPSInfo: Codable, Equatable {
    var configured: Bool? = nil
    var locked: Bool? = nil
    var pinEnabled: Bool = false
    var pbcEnabled: Bool = false
    var manufacturer: String? = nil
    var modelName: String? = nil
    var modelNumber: String? = nil
    var deviceName: String? = nil
}

/// Severity tier for passive security / misconfiguration findings.
enum RiskSeverity: Int, Codable, Comparable {
    case info = 0, low = 1, medium = 2, high = 3, critical = 4

    static func < (lhs: RiskSeverity, rhs: RiskSeverity) -> Bool { lhs.rawValue < rhs.rawValue }

    var label: String {
        switch self {
        case .critical: return "CRIT"
        case .high:     return "HIGH"
        case .medium:   return "MED"
        case .low:      return "LOW"
        case .info:     return "INFO"
        }
    }

    var colorCode: Int {
        switch self {
        case .critical: return 196   // red
        case .high:     return 208   // orange
        case .medium:   return 226   // yellow
        case .low:      return 75    // blue
        case .info:     return 244   // dim grey
        }
    }
}

/// One passive security finding on a scanned Wi-Fi signal.
struct RiskFinding: Codable, Equatable {
    let severity: RiskSeverity
    let code: String
    let title: String
    let detail: String
}

/// Aggregated risk assessment for one BSS (including cross-AP Evil Twin correlation).
struct RiskReport: Codable, Equatable {
    let score: Int               // 0…100 (higher = riskier)
    let level: String            // CRIT / HIGH / MED / LOW / OK
    let grade: String            // A / B / C / D / F
    let maxSeverity: RiskSeverity?
    let findings: [RiskFinding]

    var hasEvilTwin: Bool {
        findings.contains { $0.code.hasPrefix("EVIL-TWIN") || $0.code == "SSID-LOOKALIKE" }
    }
}

/// Decoded 802.11 beacon / probe-response Information Elements from
/// `CWNetwork.informationElementData`. Every field is optional or defaults empty so
/// APs that omit a given IE degrade cleanly.
struct BeaconInfo: Codable, Equatable {
    var utilization: Double? = nil       // IE 11 QBSS channel utilisation (0…1)
    var stationCount: Int? = nil         // IE 11 QBSS associated stations
    var admissionCapacity: Int? = nil    // IE 11 QBSS available admission capacity
    var country: String? = nil           // IE 7 ISO 3166-1 alpha-2 country code
    var secondaryOffset: Int? = nil      // IE 61 HT Operation: +1 above, -1 below, 0 none
    var wifiGen: Int? = nil              // 4 (11n), 5 (11ac), 6 (11ax), 7 (11be)
    var maxStreams: Int? = nil           // max MIMO spatial streams (1…8)
    var bssColor: Int? = nil             // IE 255:36 HE Operation BSS color (1…63)
    var pmf: String? = nil               // IE 48 RSN 802.11w: required / capable / disabled
    var ciphers: [String] = []           // IE 48 RSN group + pairwise ciphers
    var akms: [String] = []              // IE 48 RSN AKM suites
    var amendments: [String] = []        // 11k / 11r / 11v / WMM / WPS / MLO
    var apName: String? = nil            // IE 133 Cisco CCX AP Name (when printable)
    var vendors: [String] = []           // IE 221 vendor OUIs (mapped name or hex)
    var maxLegacyRateMbps: Double? = nil // IE 1 / 50 highest legacy rate (Mbps)
    var wpa1: Bool = false               // IE 221 (00:50:F2:01) legacy WPA1 present
    var wps: WPSInfo? = nil              // IE 221 (00:50:F2:04) decoded WPS TLVs
    var ieCount: Int = 0                 // number of parsed IEs
    var ieBytes: Int = 0                 // raw IE payload length in bytes
    var ieIDs: [String] = []             // unique element IDs seen (e.g. "48", "255:35")
}

/// Active Wi-Fi interface link telemetry reported alongside a scan.
struct LinkInfo: Codable, Equatable {
    var txRateMbps: Double? = nil
    var txPowerMW: Int? = nil
    var rssi: Int? = nil
    var noise: Int? = nil
    var channel: Int? = nil
    var band: Band? = nil
    var widthMHz: Int? = nil
    var phyMode: String? = nil
    var countryCode: String? = nil
    var hardwareAddress: String? = nil
}

/// One scanned network. Codable so the out-of-process scan helper can hand results
/// back as JSON verbatim (the computed properties below are not encoded).
struct BSS: Codable {
    var ssid: String
    var rssi: Int          // dBm
    var noise: Int         // dBm (0 == not measured by macOS for this BSS)
    var channel: Int
    var band: Band
    var widthMHz: Int      // 20/40/80/160/320, 0 == unknown
    var security: String
    var hidden: Bool
    /// QBSS channel utilisation (0…1) from the AP's beacon, when it broadcasts one.
    var utilization: Double? = nil
    /// Optional metadata from CWNetwork and decoded 802.11 IEs (nil when absent or
    /// omitted from older JSON payloads).
    var bssid: String? = nil
    var country: String? = nil
    var beaconInterval: Int? = nil
    var ibss: Bool? = nil
    var phyModes: [String]? = nil
    var beacon: BeaconInfo? = nil
    var risk: RiskReport? = nil

    var snr: Int? { noise < 0 ? rssi - noise : nil }      // only when noise is real
    var noiseValid: Bool { noise < 0 }
    var effectiveCountry: String? { beacon?.country ?? country }
    var stationCount: Int? { beacon?.stationCount }
    var maxStreams: Int? { beacon?.maxStreams }
    var centerFreqMHz: Double { Band.centerFreq(band, channel) }

    /// Channel number with HT40 secondary direction (`6+` / `6-`) when known on 2.4 GHz.
    var channelLabel: String {
        guard band == .ghz24, widthMHz > 20, let off = beacon?.secondaryOffset, off != 0 else {
            return "\(channel)"
        }
        return off > 0 ? "\(channel)+" : "\(channel)-"
    }

    /// Numeric Wi-Fi generation rank for sorting (7=be, 6=ax, 5=ac, 4=n, 3=g, 2=a, 1=b, 0=unknown).
    var wifiGenRank: Int {
        if let g = beacon?.wifiGen { return g }
        guard let modes = phyModes else { return 0 }
        if modes.contains("11be") { return 7 }
        if modes.contains("11ax") { return 6 }
        if modes.contains("11ac") { return 5 }
        if modes.contains("11n")  { return 4 }
        if modes.contains("11g")  { return 3 }
        if modes.contains("11a")  { return 2 }
        if modes.contains("11b")  { return 1 }
        return 0
    }

    /// Compact Wi-Fi generation label for table columns.
    var wifiGenShort: String {
        switch wifiGenRank {
        case 7: return "7"
        case 6: return band == .ghz6 ? "6E" : "6"
        case 5: return "5"
        case 4: return "4"
        case 3: return "11g"
        case 2: return "11a"
        case 1: return "11b"
        default: return "—"
        }
    }

    /// Full Wi-Fi generation description for detail views and JSON.
    var wifiGenLong: String {
        switch wifiGenRank {
        case 7: return "Wi-Fi 7 (802.11be)"
        case 6: return band == .ghz6 ? "Wi-Fi 6E (802.11ax)" : "Wi-Fi 6 (802.11ax)"
        case 5: return "Wi-Fi 5 (802.11ac)"
        case 4: return "Wi-Fi 4 (802.11n)"
        case 3: return "802.11g"
        case 2: return "802.11a"
        case 1: return "802.11b"
        default: return "—"
        }
    }

    /// Linear power (relative mW) for energy-weighted congestion scoring.
    var linearPower: Double { pow(10.0, Double(rssi) / 10.0) }

    /// Inclusive [low, high] frequency span (MHz) actually occupied, accounting
    /// for channel bonding. When an HT Operation IE gives the exact 2.4 GHz secondary
    /// offset (+1/−1), that exact 40 MHz block is used; otherwise the envelope of both
    /// possible placements is returned (see `energySpans`).
    var freqSpan: (lo: Double, hi: Double) {
        let w = widthMHz > 0 ? widthMHz : 20
        switch band {
        case .ghz24:
            let fc = Band.centerFreq(.ghz24, channel)
            if w <= 20 { return (fc - 10, fc + 10) }
            if beacon?.secondaryOffset == 1 { return (fc - 10, fc - 10 + Double(w)) }
            if beacon?.secondaryOffset == -1 { return (fc + 10 - Double(w), fc + 10) }
            return (fc + 10 - Double(w), fc - 10 + Double(w))
        case .ghz5, .ghz6, .unknown:
            // coveredChannels always yields at least the control channel, so fold the
            // covered 20 MHz slots into the frequency span they occupy; ±10 MHz widens
            // each edge slot to its full 20 MHz. (min/max, not first/last, so the result
            // is independent of the table's channel ordering.)
            let freqs = ChannelPlan.coveredChannels(band: band, control: channel, widthMHz: w)
                .map { Band.centerFreq(band, $0) }
            return (freqs.min()! - 10.0, freqs.max()! + 10.0)
        }
    }

    /// Where this AP's power lands, as (lo, hi, share) segments whose shares sum to 1 —
    /// the congestion model spreads each segment's share evenly over its width (PSD).
    /// One segment whenever the exact block is known (including 2.4 GHz HT40 when IE 61
    /// reports secondary offset +1 or −1); otherwise both HT40 placements count at half
    /// weight so an HT40 AP on ch 1 still lands real energy on ch 6.
    var energySpans: [(lo: Double, hi: Double, share: Double)] {
        let w = widthMHz > 0 ? widthMHz : 20
        guard band == .ghz24, w > 20 else { let s = freqSpan; return [(s.lo, s.hi, 1.0)] }
        let fc = Band.centerFreq(.ghz24, channel)
        if beacon?.secondaryOffset == 1 { return [(fc - 10, fc - 10 + Double(w), 1.0)] }
        if beacon?.secondaryOffset == -1 { return [(fc + 10 - Double(w), fc + 10, 1.0)] }
        return [(fc - 10, fc - 10 + Double(w), 0.5), (fc + 10 - Double(w), fc + 10, 0.5)]
    }
}

enum Band: Int, Codable {
    case unknown = 0, ghz24 = 1, ghz5 = 2, ghz6 = 3

    var label: String {
        switch self {
        case .ghz24: return "2.4"
        case .ghz5:  return "5"
        case .ghz6:  return "6"
        case .unknown: return "?"
        }
    }
    var longLabel: String {
        switch self {
        case .ghz24: return "2.4 GHz"
        case .ghz5:  return "5 GHz"
        case .ghz6:  return "6 GHz"
        case .unknown: return "?"
        }
    }

    static func from(_ raw: Int) -> Band { Band(rawValue: raw) ?? .unknown }

    /// Center frequency (MHz) of a 20 MHz control channel.
    static func centerFreq(_ band: Band, _ chan: Int) -> Double {
        switch band {
        case .ghz24:
            if chan == 14 { return 2484 }
            return 2412 + Double(chan - 1) * 5
        case .ghz5:
            return 5000 + Double(chan) * 5
        case .ghz6:
            if chan == 2 { return 5935 }
            return 5950 + Double(chan) * 5
        case .unknown:
            return 0
        }
    }
}

// MARK: - Channel plan (bonding → covered 20 MHz control channels)

enum ChannelPlan {
    // Standard 5 GHz bonded groups (control channels). Irregular due to UNII gaps. The
    // UNII-3/4 tail (165–177) bonds too — an 80 MHz AP on 165 was scored as 20 MHz.
    static let g5_40: [[Int]] = [
        [36,40],[44,48],[52,56],[60,64],
        [100,104],[108,112],[116,120],[124,128],
        [132,136],[140,144],[149,153],[157,161],
        [165,169],[173,177]
    ]
    static let g5_80: [[Int]] = [
        [36,40,44,48],[52,56,60,64],
        [100,104,108,112],[116,120,124,128],
        [132,136,140,144],[149,153,157,161],
        [165,169,173,177]
    ]
    static let g5_160: [[Int]] = [
        [36,40,44,48,52,56,60,64],
        [100,104,108,112,116,120,124,128],
        [149,153,157,161,165,169,173,177]
    ]

    /// 20 MHz control channels covered by a (control, width) transmission.
    static func coveredChannels(band: Band, control: Int, widthMHz: Int) -> [Int] {
        if widthMHz <= 20 { return [control] }
        switch band {
        case .ghz5:
            let table: [[Int]]
            switch widthMHz {
            case 40:  table = g5_40
            case 80:  table = g5_80
            case 160: table = g5_160
            default:  table = []
            }
            if let g = table.first(where: { $0.contains(control) }) { return g }
            return [control]
        case .ghz6:
            // 6 GHz is a regular grid: 20 MHz control channels are 1,5,9,...,233.
            // Channel 2 (5935 MHz) is a special low-power 20-MHz-only channel that
            // sits off the (ch-1)/4 grid, so never bond it.
            guard control >= 1, control != 2 else { return [control] }
            let slot = (control - 1) / 4          // 0-based 20 MHz slot
            let groupSize = widthMHz / 20          // # of 20 MHz slots bonded (≥1: widthMHz > 20 above)
            let start = (slot / groupSize) * groupSize
            return (0..<groupSize).map { 1 + (start + $0) * 4 }
        case .ghz24:
            return [control]
        case .unknown:
            return [control]
        }
    }

    // Candidate control channels worth recommending per band.
    static let cand24 = [1, 6, 11]
    // 165 (5825 MHz, UNII-3) is a legal non-DFS 20 MHz channel in essentially
    // every regulatory domain and a very common "spare" — include it.
    static let cand5NonDFS = [36, 40, 44, 48, 149, 153, 157, 161, 165]
    static let cand5DFS = [52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,144]
    static let cand6PSC = [5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229]

    /// True for 5 GHz channels that require DFS (radar avoidance).
    static func isDFS(_ chan: Int) -> Bool { cand5DFS.contains(chan) }
}

// MARK: - Congestion analysis

struct ChannelLoad {
    let channel: Int
    var apCount: Int = 0
    var weighted: Double = 0      // sum of linear power overlapping this channel
    var strongest: Int = -127     // strongest RSSI overlapping this channel
}

enum Analysis {
    /// Score every candidate 20 MHz control channel by the energy that lands in it.
    /// Each AP's power is spread evenly over its occupied span (PSD model), so only
    /// the overlapping fraction counts — an 80 MHz neighbour costs a 20 MHz slot a
    /// quarter of its energy, and a half-overlapping 2.4 GHz AP costs half. When the
    /// AP broadcasts QBSS airtime, mostly-idle APs are discounted (floored at 10%:
    /// an idle AP still beacons and can wake up any time). `excluding` drops your own
    /// SSIDs — moving YOUR AP moves its energy with it, so it must not repel the
    /// recommendation away from its current channel.
    static func loads(_ nets: [BSS], band: Band, candidates: [Int],
                      excluding: Set<String> = []) -> [ChannelLoad] {
        // Per-AP figures are independent of the candidate, so derive them once here
        // rather than once per (candidate × AP) pair: energySpans walks the bonding
        // tables and linearPower is a pow(), and this runs on every TUI frame.
        let aps: [(spans: [(lo: Double, hi: Double, share: Double)], energy: Double, rssi: Int)] = nets.compactMap { ap in
            guard ap.band == band, !excluding.contains(ap.ssid) else { return nil }
            let airtime = ap.utilization.map { max(0.1, $0) } ?? 1.0
            return (ap.energySpans, ap.linearPower * airtime, ap.rssi)
        }
        return candidates.map { cand in
            let fc = Band.centerFreq(band, cand)
            let slot = (lo: fc - 10.0, hi: fc + 10.0)
            var load = ChannelLoad(channel: cand)
            for ap in aps {
                // The slice of the AP's PSD that lands in this slot, summed over its spans.
                var frac = 0.0
                for s in ap.spans {
                    let overlap = min(s.hi, slot.hi) - max(s.lo, slot.lo)
                    if overlap > 0 { frac += s.share * overlap / (s.hi - s.lo) }
                }
                guard frac > 0 else { continue }
                load.apCount += 1
                load.weighted += ap.energy * frac
                load.strongest = max(load.strongest, ap.rssi)
            }
            return load
        }
    }

    /// Order two channel loads cleanest-first: least overlapping energy, then fewest
    /// APs, then lowest channel (a deterministic tie-break). Extracted from `recommend`
    /// so the ordering policy is unit-testable on its own.
    static func cleaner(_ a: ChannelLoad, _ b: ChannelLoad) -> Bool {
        if a.weighted != b.weighted { return a.weighted < b.weighted }
        if a.apCount != b.apCount { return a.apCount < b.apCount }
        return a.channel < b.channel
    }

    /// Cleanest candidates first (least overlapping energy, then fewest APs).
    static func recommend(_ nets: [BSS], band: Band, candidates: [Int],
                          excluding: Set<String> = []) -> [ChannelLoad] {
        loads(nets, band: band, candidates: candidates, excluding: excluding).sorted(by: cleaner)
    }
}

/// "+N dB" tag for how much busier a candidate is than the cleanest one (`best`),
/// both ChannelLoad.weighted energy sums (+3dB ≈ double the interfering energy).
/// nil when there's nothing meaningful to say: the candidate is clean, it's within
/// rounding of best, or best is silent (a margin over silence is infinite — the ap
/// count already tells that story).
func loadMarginLabel(_ w: Double, best: Double) -> String? {
    guard w > 0, best > 0 else { return nil }
    let db = max(0, Int((10 * log10(w / best)).rounded()))
    return db == 0 ? nil : "+\(db)dB"
}

// MARK: - Survey log (channel quality over time; --log / --report)

/// One network as logged to a survey JSONL file — just the fields scoring needs.
struct SurveyNet: Codable {
    let ssid: String
    let rssi: Int
    let channel: Int
    let band: Int
    let widthMHz: Int
    let utilization: Double?

    init(_ b: BSS) {
        ssid = b.ssid; rssi = b.rssi; channel = b.channel
        band = b.band.rawValue; widthMHz = b.widthMHz; utilization = b.utilization
    }
    /// Back to a BSS for scoring (fields not logged get inert defaults).
    var bss: BSS {
        BSS(ssid: ssid, rssi: rssi, noise: 0, channel: channel, band: Band.from(band),
            widthMHz: widthMHz, security: "", hidden: false, utilization: utilization)
    }
}

/// One logged scan: epoch seconds + what was in the air. `conn` is the connected
/// SSID at the time of the scan — logged because `--report` runs no scan helper and
/// macOS denies the front-end that name, so the log itself is the only way report
/// mode can keep the "your own networks are excluded" promise. Optional: lines
/// written before it existed still decode (as nil).
struct SurveyScan: Codable {
    let ts: Double
    let nets: [SurveyNet]
    let conn: String?

    init(ts: Double, nets: [SurveyNet], conn: String? = nil) {
        self.ts = ts; self.nets = nets; self.conn = conn
    }

    /// True when every logged RSSI, width and utilization is a physically possible one.
    /// A survey log is a plain text file, so a hand-edited or corrupted line can decode
    /// as well-formed JSON while carrying nonsense, and three fields do damage:
    /// - rssi: linearPower is 10^(rssi/10), so past ~3080 dBm it overflows to +inf,
    ///   poisons every average it lands in and traps the Int conversion that formats it
    ///   as dB. A received signal is never above 0 dBm.
    /// - widthMHz: the 6 GHz bonding table builds one slot per 20 MHz of width, so a
    ///   huge width stalls or crashes the run. No Wi-Fi channel is wider than 320 MHz.
    /// - utilization: it scales the energy, so a huge one hits the same +inf trap as
    ///   rssi. QBSS load is a fraction, 0…1.
    /// - ts: the report's time range and hour buckets come from it. A wild value (1e300)
    ///   formatted as an empty date — "08:05 → " in the header — and dropped the scan into
    ///   a made-up hour. A log line is written between 1970 and 2100.
    /// Any of them out of range means the line is junk, and `--report` drops it exactly
    /// as it drops a truncated one.
    var plausible: Bool {
        (0...4_102_444_800).contains(ts) && nets.allSatisfy {
            $0.rssi <= 0 && (0...320).contains($0.widthMHz)
                && $0.utilization.map { (0...1).contains($0) } ?? true
        }
    }
}

enum Survey {
    /// Average load per candidate over several scans — each scan scored independently
    /// then averaged, so the result is per-scan energy, comparable between hours with
    /// different scan counts. apCount/strongest report the peak seen, not the mean.
    static func averageLoads(_ scans: [[BSS]], band: Band, candidates: [Int],
                             excluding: Set<String> = []) -> [ChannelLoad] {
        var acc = candidates.map { ChannelLoad(channel: $0) }
        guard !scans.isEmpty else { return acc }
        for scan in scans {
            let loads = Analysis.loads(scan, band: band, candidates: candidates, excluding: excluding)
            for i in acc.indices {
                acc[i].weighted += loads[i].weighted
                acc[i].apCount = max(acc[i].apCount, loads[i].apCount)
                acc[i].strongest = max(acc[i].strongest, loads[i].strongest)
            }
        }
        for i in acc.indices { acc[i].weighted /= Double(scans.count) }
        return acc
    }

    /// Group logged scans by hour of day. `hourOf` maps epoch seconds → 0…23 and is
    /// injected so callers pick the calendar/timezone (and tests stay deterministic).
    static func byHour(_ scans: [SurveyScan], hourOf: (Double) -> Int) -> [Int: [[BSS]]] {
        var out: [Int: [[BSS]]] = [:]
        for s in scans { out[hourOf(s.ts), default: []].append(s.nets.map { $0.bss }) }
        return out
    }

    /// The all-day pick: the channel whose WORST hour is cleanest (minimax). A channel
    /// that's pristine at 4am but slammed at 9pm loses to one that's merely OK all day.
    static func allDayPick(_ hourlyLoads: [[ChannelLoad]]) -> ChannelLoad? {
        var worst: [Int: ChannelLoad] = [:]
        for loads in hourlyLoads {
            for l in loads {
                if let w = worst[l.channel] {
                    if l.weighted > w.weighted { worst[l.channel] = l }
                } else {
                    worst[l.channel] = l
                }
            }
        }
        return worst.values.min(by: Analysis.cleaner)
    }
}

// MARK: - Survey report (--report)

extension Survey {
    /// The scans of a JSONL survey log. Lines that do not decode (a truncated last line, a
    /// stray edit) are dropped, and so are lines that decode but cannot be real (see
    /// SurveyScan.plausible): an impossible RSSI or utilization is +inf energy, which
    /// poisons every average and used to kill the run with a conversion trap, and an
    /// impossible width stalls the 6 GHz bonding table.
    static func parseLog(_ raw: String) -> [SurveyScan] {
        let dec = JSONDecoder()
        return raw.split(whereSeparator: \.isNewline)
            .compactMap { try? dec.decode(SurveyScan.self, from: Data($0.utf8)) }
            .filter { $0.plausible }
    }

    /// The bands a report ranks: each band's candidate channels and the note it prints.
    static let reportPlans: [(band: Band, candidates: [Int], note: String)] = [
        (.ghz24, ChannelPlan.cand24, "1/6/11 only"),
        (.ghz5, ChannelPlan.cand5NonDFS, "non-DFS"),
        (.ghz6, ChannelPlan.cand6PSC, "PSC"),
    ]

    /// An average interference energy as the report prints it: "-71dBm", or "clean".
    static func loadText(_ w: Double) -> String { w > 0 ? "\(Int((10 * log10(w)).rounded()))dBm" : "clean" }

    /// The `--report` text for `scans`: a header with the time range and the networks left
    /// out, then per band (only bands the log saw) the cleanest candidate for each hour of
    /// day and the minimax all-day pick. Congestion is time-of-day dependent — an
    /// evening-only scan misleads — so each hour is ranked on its own scans. `excluding`
    /// gets every scan's recorded `conn` added: report mode runs no scan helper, and macOS
    /// denies the front-end the connected name, so the log is the only source for it.
    /// `hourOf` and `dateText` map epoch seconds to the local hour / a date string, injected
    /// so the caller picks the calendar and the tests stay deterministic. Empty in → empty out.
    static func reportLines(_ scans: [SurveyScan], excluding: Set<String>,
                            hourOf: (Double) -> Int, dateText: (Double) -> String) -> [String] {
        guard let tsMin = scans.map({ $0.ts }).min(), let tsMax = scans.map({ $0.ts }).max() else { return [] }
        var excl = excluding
        for s in scans { if let c = s.conn { excl.insert(c) } }
        let hourly = byHour(scans, hourOf: hourOf)

        var out = [Ansi.bold("wifiscan survey — \(scans.count) scans, \(dateText(tsMin)) → \(dateText(tsMax))")]
        if !excl.isEmpty {
            out.append(Ansi.dim("ignoring your networks: \(excl.sorted().map(sanitizeSSID).joined(separator: ", "))"))
        } else {
            // Nothing to exclude means the log has no connected SSID in it (it predates that
            // field) — say so, or a ranking that counts your own AP looks unexplained.
            out.append(Ansi.dim("no networks excluded — this log records no connected SSID; pass --exclude-ssid to keep your own AP out"))
        }

        for plan in reportPlans {
            guard scans.contains(where: { $0.nets.contains { Band.from($0.band) == plan.band } }) else { continue }
            out.append("")
            out.append(Ansi.bold(Ansi.fg256("▎ \(plan.band.longLabel)  (\(plan.note))", Pal.heading)))
            var hourlyLoads: [[ChannelLoad]] = []
            for h in hourly.keys.sorted() {
                let hourScans = hourly[h]!
                let loads = averageLoads(hourScans, band: plan.band, candidates: plan.candidates, excluding: excl)
                hourlyLoads.append(loads)
                let best = loads.min(by: Analysis.cleaner)!   // candidates are never empty
                let hh = padLeft(String(format: "%02d:00", h), 6)
                out.append("  \(hh)  ch \(padTo("\(best.channel)", 4)) \(padLeft(loadText(best.weighted), 8))  (\(hourScans.count) scans)")
            }
            if let pick = allDayPick(hourlyLoads) {
                out.append("  " + Ansi.bold(Ansi.fg256("all-day pick: ch \(pick.channel)", Pal.best))
                    + Ansi.dim("  (worst hour \(loadText(pick.weighted)))"))
            }
        }
        return out
    }
}

// MARK: - Sorting

enum SortKey {
    case power, snr, channel, name, band, width, security, util, gen, stations, risk
    var label: String {
        switch self {
        case .power: return "Power"
        case .snr: return "SNR"
        case .channel: return "Channel"
        case .name: return "Name"
        case .band: return "Band"
        case .width: return "Width"
        case .security: return "Security"
        case .util: return "Load"
        case .gen: return "Gen"
        case .stations: return "Sta"
        case .risk: return "Risk"
        }
    }
}

/// Three-way compare with a direction flag: -1 ⇒ x first, 0 ⇒ tie, +1 ⇒ y first.
/// `desc: true` puts the larger value first (most keys' default direction). Generic, so
/// the Int keys and the Double QBSS utilization share one body.
func cmpDir<T: Comparable>(_ x: T, _ y: T, desc: Bool) -> Int {
    if x == y { return 0 }
    return (x < y) != desc ? -1 : 1
}
/// Ascending three-way string compare.
func cmpAsc(_ x: String, _ y: String) -> Int {
    if x == y { return 0 }
    return x < y ? -1 : 1
}

/// Primary comparison for `key` in its default (descending-ish) direction; 0 ⇒ the
/// pair ties on this key. Kept separate from the tie-break so an ascending sort can
/// flip ONLY the primary direction — reversing a fully sorted array would flip the
/// tie-breaks too. Unmeasured SNR/utilization/stations sort below measured values via
/// sentinels (-999 / -1).
func netPrimary(_ a: BSS, _ b: BSS, by key: SortKey) -> Int {
    switch key {
    case .power:    return cmpDir(a.rssi, b.rssi, desc: true)
    case .snr:      return cmpDir(a.snr ?? -999, b.snr ?? -999, desc: true)
    case .channel:  return cmpDir(a.channel, b.channel, desc: false)
    case .name:     return cmpAsc(a.ssid.lowercased(), b.ssid.lowercased())
    case .band:     return cmpDir(a.band.rawValue, b.band.rawValue, desc: false)
    case .width:    return cmpDir(a.widthMHz, b.widthMHz, desc: true)
    case .security: return cmpAsc(a.security, b.security)
    case .util:     return cmpDir(a.utilization ?? -1, b.utilization ?? -1, desc: true)
    case .gen:      return cmpDir(a.wifiGenRank, b.wifiGenRank, desc: true)
    case .stations: return cmpDir(a.stationCount ?? -1, b.stationCount ?? -1, desc: true)
    case .risk:     return cmpDir(a.risk?.score ?? -1, b.risk?.score ?? -1, desc: true)
    }
}

/// Tie-break for primary-equal pairs: strongest RSSI first (name A→Z for power,
/// whose primary IS the RSSI), then every other field, so only identical rows tie.
/// Without the field pass, two networks with the same name and signal (a mesh, a
/// dual-band AP) kept whatever order the scan returned them in, and `--json`
/// reordered them between runs. Direction-independent, so ties read identically
/// whichever way the primary is flipped.
func netTieBreak(_ a: BSS, _ b: BSS, by key: SortKey) -> Bool {
    if key == .power, a.ssid != b.ssid { return a.ssid < b.ssid }
    if a.rssi != b.rssi { return a.rssi > b.rssi }
    if a.ssid != b.ssid { return a.ssid < b.ssid }
    if a.channel != b.channel { return a.channel < b.channel }
    if a.band != b.band { return a.band.rawValue < b.band.rawValue }
    if a.widthMHz != b.widthMHz { return a.widthMHz > b.widthMHz }
    if a.security != b.security { return a.security < b.security }
    if a.noise != b.noise { return a.noise < b.noise }
    if a.hidden != b.hidden { return !a.hidden }
    return (a.utilization ?? -1) > (b.utilization ?? -1)
}

/// Strict "a before b" for `key` — primary (flipped when `ascending`), then the
/// direction-independent tie-break.
func netBefore(_ a: BSS, _ b: BSS, by key: SortKey, ascending: Bool = false) -> Bool {
    let p = netPrimary(a, b, by: key)
    if p != 0 { return ascending ? p > 0 : p < 0 }
    return netTieBreak(a, b, by: key)
}

func sortNets(_ nets: [BSS], by key: SortKey, ascending: Bool) -> [BSS] {
    nets.sorted { netBefore($0, $1, by: key, ascending: ascending) }
}

// MARK: - Command line

/// Shared by --sort and the prefs file (SortKey.label.lowercased() maps back here).
let sortNames: [String: SortKey] = [
    "power": .power, "snr": .snr, "chan": .channel, "channel": .channel, "name": .name,
    "band": .band, "width": .width, "sec": .security, "security": .security,
    "load": .util, "util": .util, "gen": .gen, "wifi": .gen, "sta": .stations, "stations": .stations,
    "risk": .risk,
]
/// Shared by --band and the prefs file ("all" → no filter).
let bandNames: [String: Band?] = [
    "2.4": .ghz24, "2": .ghz24, "24": .ghz24, "5": .ghz5, "6": .ghz6, "all": nil,
]

enum Mode: Equatable { case tui, once, audit, json, diag, report, help, version }

/// Parsed command line (the internal `--scan-daemon` is handled before parsing). `band`
/// is nil when --band was not given and `.some(nil)` for `--band all`. `logPath` and
/// `reportPath` are as typed: main expands `~` and checks that the log is writable.
struct Options: Equatable {
    var mode: Mode = .tui
    var band: Band?? = nil
    var sort: SortKey? = nil
    var excludeSSIDs: Set<String> = []
    var logPath: String? = nil
    var reportPath: String? = nil
    var verbose: Bool = false
    var security: Bool = false
}

/// A command-line usage error: the message main prints on stderr before exiting 2.
struct UsageError: Error, Equatable {
    let message: String
    init(_ what: String) { message = "error: \(what) (see --help)" }
}

/// Parse argv (without argv[0]). `--help` / `-h` and `--version` / `-V` anywhere win, as
/// before. The modes (`--once`, `--audit`, `--json`, `--diag`, `--report FILE`) are mutually
/// exclusive. `--security` / `-S` enables Whitehat/Security mode for TUI, `--once`, and `--json`.
func parseArguments(_ args: [String]) -> Result<Options, UsageError> {
    if args.contains("--help") || args.contains("-h") { return .success(Options(mode: .help)) }
    if args.contains("--version") || args.contains("-V") { return .success(Options(mode: .version)) }
    let modeFlags: [String: Mode] = [
        "--once": .once, "--audit": .audit, "--json": .json, "--diag": .diag, "--report": .report,
    ]
    var o = Options()
    var modeFlag: String?
    var i = 0
    while i < args.count {
        let a = args[i]
        func value() -> String? { i += 1; return i < args.count ? args[i] : nil }
        if let m = modeFlags[a] {
            if let other = modeFlag, other != a {
                return .failure(UsageError("\(other) and \(a) are mutually exclusive"))
            }
            o.mode = m; modeFlag = a
        }
        switch a {
        case "--once", "--json", "--diag":
            break
        case "--audit":
            o.security = true
        case "--security", "-S":
            o.security = true
        case "--verbose", "-v":
            o.verbose = true
        case "--report":
            guard let v = value(), !v.isEmpty else { return .failure(UsageError("--report needs a file path")) }
            o.reportPath = v
        case "--band":
            guard let v = value(), let b = bandNames[v] else { return .failure(UsageError("--band needs 2.4|5|6|all")) }
            o.band = .some(b)
        case "--sort":
            guard let v = value(), let k = sortNames[v] else {
                return .failure(UsageError("--sort needs power|snr|channel|name|band|width|security|load|gen|sta|risk"))
            }
            o.sort = k
        case "--exclude-ssid":
            guard let v = value(), !v.isEmpty else { return .failure(UsageError("--exclude-ssid needs a network name")) }
            o.excludeSSIDs.formUnion(v.split(separator: ",").map(String.init))
        case "--log":
            guard let v = value(), !v.isEmpty else { return .failure(UsageError("--log needs a file path")) }
            o.logPath = v
        default:
            return .failure(UsageError("unknown option '\(a)'"))
        }
        i += 1
    }
    return .success(o)
}

// MARK: - CoreWLAN value mappings & 802.11 Information Element parser

/// Map a CWChannelWidth raw value to MHz (0 == unknown). 5 is speculative — CoreWLAN
/// has no public 320 MHz case yet, but Wi-Fi 7 APs exist; if Apple adds it, this stops
/// a 320 MHz neighbour from being scored as a 20 MHz one.
func widthCodeToMHz(_ raw: Int) -> Int {
    switch raw {
    case 1: return 20
    case 2: return 40
    case 3: return 80
    case 4: return 160
    case 5: return 320
    default: return 0
    }
}

/// Map a CWPHYMode raw value to its 802.11 mode name (nil when none / unknown).
/// Using raw integers avoids depending on macOS 15+ SDK symbols for `.mode11be`.
func phyModeCodeToLabel(_ raw: Int) -> String? {
    switch raw {
    case 1: return "11a"
    case 2: return "11b"
    case 3: return "11g"
    case 4: return "11n"
    case 5: return "11ac"
    case 6: return "11ax"
    case 7: return "11be"
    default: return nil
    }
}

private let rsnCiphers: [UInt8: String] = [
    1: "WEP-40", 2: "TKIP", 4: "CCMP-128", 5: "WEP-104",
    6: "BIP-CMAC-128", 8: "GCMP-128", 9: "GCMP-256", 10: "CCMP-256",
    11: "BIP-GMAC-128", 12: "BIP-GMAC-256", 13: "BIP-CMAC-256",
]

private let rsnAKMs: [UInt8: String] = [
    1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK",
    5: "802.1X-SHA256", 6: "PSK-SHA256", 8: "SAE", 9: "FT-SAE",
    11: "SuiteB-128", 12: "SuiteB-192", 18: "OWE", 24: "SAE-EXT", 25: "FT-SAE-EXT",
]

private let ouiVendors: [UInt32: String] = [
    0x00037F: "Qualcomm/Atheros",
    0x000B86: "Aruba",
    0x000C43: "MediaTek/Ralink",
    0x001018: "Broadcom",
    0x00156D: "Ubiquiti",
    0x0017F2: "Apple",
    0x00180A: "Meraki",
    0x0019E0: "TP-Link",
    0x0024B2: "Netgear",
    0x004096: "Cisco",
    0x0050F2: "Microsoft/WFA",
    0x00A0F8: "Zebra/Symbol",
    0x00E04C: "Realtek",
    0x080028: "Texas Instruments",
    0x18E829: "Ubiquiti",
    0x24A43C: "Ubiquiti",
    0x506F9A: "Wi-Fi Alliance",
    0x8CFDF0: "Qualcomm",
    0xAC8674: "OpenMesh",
    0xDC9FDB: "Ubiquiti",
    0xFCECDA: "Ubiquiti",
]

private func u16LE(_ b: [UInt8], _ at: Int) -> Int { Int(b[at]) | (Int(b[at + 1]) << 8) }

private func appendUnique(_ value: String, to list: inout [String]) {
    if !list.contains(value) { list.append(value) }
}

/// Highest supported spatial stream count (1…8) from a 16-bit VHT or HE MCS map.
/// Each 2-bit pair encodes support for stream s; 0b11 means not supported.
func mcsMapStreams(_ map: Int) -> Int {
    var best = 0
    for s in 1...8 {
        if ((map >> ((s - 1) * 2)) & 0x03) != 0x03 { best = s }
    }
    return best
}

private func rsnSuite(_ b: [UInt8], _ at: Int, table: [UInt8: String]) -> String {
    let o0 = b[at], o1 = b[at + 1], o2 = b[at + 2], t = b[at + 3]
    if o0 == 0x00 && o1 == 0x0F && o2 == 0xAC {
        return table[t] ?? "00:0f:ac:\(t)"
    }
    return String(format: "%02x:%02x:%02x:%d", o0, o1, o2, t)
}

private func parseRSN(_ b: [UInt8], start: Int, len: Int, into info: inout BeaconInfo) {
    guard len >= 8, u16LE(b, start) == 1 else { return }
    let end = start + len
    appendUnique(rsnSuite(b, start + 2, table: rsnCiphers), to: &info.ciphers)
    let pCount = u16LE(b, start + 6)
    var pos = start + 8
    guard pos + pCount * 4 <= end else { return }
    for _ in 0..<pCount {
        appendUnique(rsnSuite(b, pos, table: rsnCiphers), to: &info.ciphers)
        pos += 4
    }
    guard pos + 2 <= end else { return }
    let aCount = u16LE(b, pos)
    pos += 2
    guard pos + aCount * 4 <= end else { return }
    for _ in 0..<aCount {
        appendUnique(rsnSuite(b, pos, table: rsnAKMs), to: &info.akms)
        pos += 4
    }
    guard pos + 2 <= end else { return }
    let caps = u16LE(b, pos)
    let mfpr = (caps & (1 << 6)) != 0
    let mfpc = (caps & (1 << 7)) != 0
    info.pmf = mfpr ? "required" : (mfpc ? "capable" : "disabled")
}

private func parseCountryIE(_ b: [UInt8], start: Int, len: Int) -> String? {
    guard len >= 2 else { return nil }
    let c0 = b[start], c1 = b[start + 1]
    guard (65...90).contains(c0), (65...90).contains(c1) else { return nil }
    return String(decoding: [c0, c1], as: UTF8.self)
}

/// Cisco CCX IE 133: null-padded ASCII AP hostname at bytes 10..<26.
private func parseCiscoAPName(_ b: [UInt8], start: Int, len: Int) -> String? {
    guard len >= 26 else { return nil }
    var chars: [UInt8] = []
    for k in 10..<26 {
        let c = b[start + k]
        if c == 0 { break }
        guard (0x20...0x7E).contains(c) else { return nil }
        chars.append(c)
    }
    let name = String(decoding: chars, as: UTF8.self).trimmingCharacters(in: .whitespaces)
    return name.isEmpty ? nil : name
}

private func parseStandardIE(_ id: Int, _ b: [UInt8], start: Int, len: Int, into info: inout BeaconInfo) {
    switch id {
    case 1, 50:   // Supported Rates / Extended Supported Rates
        for k in 0..<len {
            let v = Int(b[start + k] & 0x7F)
            if (2...108).contains(v) {
                info.maxLegacyRateMbps = max(info.maxLegacyRateMbps ?? 0, Double(v) * 0.5)
            }
        }
    case 7:       // Country
        if let cc = parseCountryIE(b, start: start, len: len) { info.country = cc }
    case 11:      // QBSS Load (u16 stationCount, u8 utilization/255, u16 admissionCapacity)
        if len >= 3 {
            info.stationCount = u16LE(b, start)
            info.utilization = Double(b[start + 2]) / 255.0
            if len >= 5 { info.admissionCapacity = u16LE(b, start + 3) }
        }
    case 45:      // HT Capabilities (802.11n / Wi-Fi 4)
        info.wifiGen = max(info.wifiGen ?? 0, 4)
        if len >= 7 {
            var nss = 0
            for k in 1...4 where b[start + 2 + k] != 0 { nss = k }
            if nss > 0 { info.maxStreams = max(info.maxStreams ?? 0, nss) }
        }
    case 48:      // RSN (WPA2/WPA3 ciphers, AKMs, PMF)
        parseRSN(b, start: start, len: len, into: &info)
    case 54:      // Mobility Domain (802.11r Fast Transition)
        appendUnique("11r", to: &info.amendments)
    case 61:      // HT Operation (2.4 GHz HT40 secondary channel offset)
        info.wifiGen = max(info.wifiGen ?? 0, 4)
        if len >= 2 {
            switch b[start + 1] & 0x03 {
            case 1: info.secondaryOffset = 1
            case 3: info.secondaryOffset = -1
            case 0: info.secondaryOffset = 0
            default: break
            }
        }
    case 70:      // RM Enabled Capabilities (802.11k Radio Measurement)
        appendUnique("11k", to: &info.amendments)
    case 127:     // Extended Capabilities (bit 19 = octet 2 bit 3 = 802.11v BSS Transition)
        if len >= 3, (b[start + 2] & 0x08) != 0 { appendUnique("11v", to: &info.amendments) }
    case 133:     // Cisco CCX AP Name
        if let name = parseCiscoAPName(b, start: start, len: len) { info.apName = name }
    case 191:     // VHT Capabilities (802.11ac / Wi-Fi 5)
        info.wifiGen = max(info.wifiGen ?? 0, 5)
        if len >= 6 {
            let nss = mcsMapStreams(u16LE(b, start + 4))
            if nss > 0 { info.maxStreams = max(info.maxStreams ?? 0, nss) }
        }
    case 192:     // VHT Operation
        info.wifiGen = max(info.wifiGen ?? 0, 5)
    case 221:     // Vendor Specific (OUI + WPA1/WMM/WPS decoding)
        guard len >= 3 else { return }
        let o0 = b[start], o1 = b[start + 1], o2 = b[start + 2]
        let key = (UInt32(o0) << 16) | (UInt32(o1) << 8) | UInt32(o2)
        if key == 0x0050F2, len >= 4 {
            switch b[start + 3] {
            case 1: info.wpa1 = true
            case 2: appendUnique("WMM", to: &info.amendments)
            case 4:
                appendUnique("WPS", to: &info.amendments)
                info.wps = parseWPSTLVs(b, start: start + 4, len: len - 4)
            default: break
            }
        }
        let name = ouiVendors[key] ?? String(format: "%02x:%02x:%02x", o0, o1, o2)
        appendUnique(name, to: &info.vendors)
    default:
        break
    }
}

private func u16BE(_ b: [UInt8], _ at: Int) -> Int { (Int(b[at]) << 8) | Int(b[at + 1]) }

private func wpsString(_ b: [UInt8], _ start: Int, _ len: Int) -> String? {
    guard len > 0 else { return nil }
    let s = sanitizeSSID(String(decoding: b[start..<(start + len)], as: UTF8.self))
        .trimmingCharacters(in: .whitespaces)
    return s.isEmpty ? nil : s
}

/// Decode big-endian WPS (Wi-Fi Simple Configuration) TLV attributes inside IE 221 (00:50:F2:04).
private func parseWPSTLVs(_ b: [UInt8], start: Int, len: Int) -> WPSInfo {
    var w = WPSInfo()
    let end = start + len
    var pos = start
    while pos + 4 <= end {
        let attr = u16BE(b, pos)
        let alen = u16BE(b, pos + 2)
        let body = pos + 4
        guard body + alen <= end else { break }
        switch attr {
        case 0x1044: if alen >= 1 { w.configured = b[body] == 2 }
        case 0x1057: if alen >= 1 { w.locked = b[body] != 0 }
        case 0x1008:
            if alen >= 2 {
                let m = u16BE(b, body)
                if (m & 0x010C) != 0 { w.pinEnabled = true }
                if (m & 0x0080) != 0 { w.pbcEnabled = true }
            }
        case 0x1021: if let s = wpsString(b, body, alen) { w.manufacturer = s }
        case 0x1023: if let s = wpsString(b, body, alen) { w.modelName = s }
        case 0x1024: if let s = wpsString(b, body, alen) { w.modelNumber = s }
        case 0x1011: if let s = wpsString(b, body, alen) { w.deviceName = s }
        default: break
        }
        pos = body + alen
    }
    return w
}

private func parseExtIE(_ ext: Int, _ b: [UInt8], start: Int, len: Int, into info: inout BeaconInfo) {
    switch ext {
    case 35:         // HE Capabilities (802.11ax / Wi-Fi 6 / 6E)
        info.wifiGen = max(info.wifiGen ?? 0, 6)
        if len >= 20 {
            let nss = mcsMapStreams(u16LE(b, start + 18))
            if nss > 0 { info.maxStreams = max(info.maxStreams ?? 0, nss) }
        }
    case 36:         // HE Operation (BSS Color)
        info.wifiGen = max(info.wifiGen ?? 0, 6)
        if len >= 5 {
            let cb = b[start + 4]
            let color = Int(cb & 0x3F)
            if (cb & 0x80) == 0, color > 0 { info.bssColor = color }
        }
    case 106, 108:   // EHT Operation / Capabilities (802.11be / Wi-Fi 7)
        info.wifiGen = max(info.wifiGen ?? 0, 7)
    case 107:        // Multi-Link (Wi-Fi 7 MLO)
        info.wifiGen = max(info.wifiGen ?? 0, 7)
        appendUnique("MLO", to: &info.amendments)
    default:
        break
    }
}

/// Decode all supported 802.11 Information Elements from a beacon / probe-response
/// payload (`CWNetwork.informationElementData`). Stops safely on truncated trailing
/// elements and returns nil when no complete element is present.
func parseBeaconIEs(_ ies: Data?) -> BeaconInfo? {
    guard let ies = ies, !ies.isEmpty else { return nil }
    let b = [UInt8](ies)
    var info = BeaconInfo()
    info.ieBytes = b.count
    var i = 0
    while i + 2 <= b.count {
        let id = Int(b[i]), len = Int(b[i + 1])
        let body = i + 2
        guard body + len <= b.count else { break }
        info.ieCount += 1
        let tag: String
        if id == 255, len >= 1 {
            let ext = Int(b[body])
            tag = "255:\(ext)"
            parseExtIE(ext, b, start: body, len: len, into: &info)
        } else {
            tag = "\(id)"
            parseStandardIE(id, b, start: body, len: len, into: &info)
        }
        appendUnique(tag, to: &info.ieIDs)
        i = body + len
    }
    return info.ieCount > 0 ? info : nil
}

/// Channel utilisation (0…1) from an AP's raw 802.11 information elements, when it
/// broadcasts a QBSS Load element (id 11). nil when absent or malformed.
func qbssUtilization(_ ies: Data?) -> Double? { parseBeaconIEs(ies)?.utilization }

/// Signal → 256-colour palette index. The fallback for terminals without truecolor
/// (see signalRGB for the 24-bit gradient used on Ghostty et al.).
func signalColorCode(_ rssi: Int) -> Int {
    switch rssi {
    case let r where r >= -50: return 46    // bright green
    case let r where r >= -60: return 82    // green
    case let r where r >= -67: return 226   // yellow
    case let r where r >= -75: return 208   // orange
    default: return 196                      // red
    }
}

// MARK: - Truecolor gradients (24-bit; used when the terminal advertises COLORTERM)

typealias RGB = (r: Int, g: Int, b: Int)

/// Linear interpolation across an ascending list of (position, colour) stops.
/// Clamps below the first / above the last stop.
func lerpRGB(_ x: Double, _ stops: [(at: Double, rgb: RGB)]) -> RGB {
    guard let first = stops.first else { return (255, 255, 255) }
    if x <= first.at { return first.rgb }
    for i in 1..<stops.count {
        let lo = stops[i - 1], hi = stops[i]
        if x <= hi.at {
            // We only reach segment i once x has cleared every earlier stop, so
            // lo.at < x ≤ hi.at here ⇒ hi.at > lo.at strictly ⇒ the divide is safe.
            let t = (x - lo.at) / (hi.at - lo.at)
            return (Int((Double(lo.rgb.r) + t * Double(hi.rgb.r - lo.rgb.r)).rounded()),
                    Int((Double(lo.rgb.g) + t * Double(hi.rgb.g - lo.rgb.g)).rounded()),
                    Int((Double(lo.rgb.b) + t * Double(hi.rgb.b - lo.rgb.b)).rounded()))
        }
    }
    return stops.last!.rgb
}

// Stop tables live at file scope so the per-cell colour calls below don't rebuild
// (heap-allocate) them on every invocation — they run for every coloured cell of
// every frame.

/// dBm stops: red (weak) → amber → green (strong). The positions mirror
/// signalColorCode's buckets so the two paths agree.
private let signalStops: [(at: Double, rgb: RGB)] = [
    (-85, (220,  60,  55)),   // red
    (-75, (235, 140,  45)),   // orange
    (-67, (228, 210,  70)),   // yellow
    (-60, (120, 205,  80)),   // green
    (-50, ( 60, 220,  95)),   // bright green
]

/// Congestion-fraction stops: green (quiet) → red (busiest), matching loadColor's buckets.
private let congestionStops: [(at: Double, rgb: RGB)] = [
    (0.00, ( 70, 200,  90)),   // green — quiet
    (0.45, (228, 210,  70)),   // yellow
    (0.70, (235, 140,  45)),   // orange
    (1.00, (220,  60,  55)),   // red — most congested
]

/// Signal → smooth 24-bit colour by dBm.
func signalRGB(_ rssi: Int) -> RGB { lerpRGB(Double(rssi), signalStops) }

/// Congestion fraction (0 = quiet → 1 = busiest in band) → green → red.
func congestionRGB(_ frac: Double) -> RGB { lerpRGB(max(0, min(1, frac)), congestionStops) }

// MARK: - Sub-cell bars (Unicode eighth-blocks)

/// Eighth-block partial cells, index 1…7 = 1/8…7/8 of a cell filled from the left.
private let eighthBlocks = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"]

/// A horizontal bar with sub-cell precision: the *filled* portion only (no track),
/// `fraction` of `width` full cells, the final partial cell drawn with an eighth-
/// block glyph. Any positive fraction shows at least a 1/8 sliver so faint signals
/// stay visible. Each glyph is one display column wide, so callers can pad/clip by
/// display width as usual.
func subCellBar(_ fraction: Double, width: Int) -> String {
    guard width > 0 else { return "" }
    let f = max(0.0, min(1.0, fraction))
    if f <= 0 { return "" }
    let eighths = max(1, Int((f * Double(width) * 8).rounded()))
    let full = eighths / 8, rem = eighths % 8
    return String(repeating: "█", count: full) + eighthBlocks[rem]
}

/// Vertical-bar sparkline glyphs (▁ lowest … █ highest), one display cell each.
private let sparkGlyphs = ["▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"]

/// Render a run of RSSI samples as a sparkline, each value mapped onto the
/// [lo,hi] dBm scale (the same -90…-30 window the signal bar uses). Empty in →
/// empty out, so callers can pad/clip by display width.
func sparkline(_ samples: [Int], lo: Int = -90, hi: Int = -30) -> String {
    guard !samples.isEmpty, hi > lo else { return "" }
    let span = Double(hi - lo), top = Double(sparkGlyphs.count - 1)
    return samples.map { v in
        let f = max(0.0, min(1.0, (Double(v) - Double(lo)) / span))
        return sparkGlyphs[Int((f * top).rounded())]
    }.joined()
}

/// Stable per-network identity for history tracking. macOS denies third parties the
/// BSSID, so we key on name+channel+band — good enough except for multiple cloaked
/// APs sharing a channel (they alias, which is acceptable for a trend sparkline).
func netKey(_ b: BSS) -> String { "\(b.ssid)|\(b.channel)|\(b.band.rawValue)" }

// MARK: - Per-band accent colours (quick visual grouping of the Band column)

/// 24-bit band tint: 2.4 amber · 5 sky-blue · 6 violet.
func bandRGB(_ b: Band) -> RGB {
    switch b {
    case .ghz24:   return (240, 185,  95)
    case .ghz5:    return ( 95, 190, 240)
    case .ghz6:    return (195, 145, 240)
    case .unknown: return (170, 170, 170)
    }
}

/// 256-palette fallback for bandRGB.
func bandColorCode(_ b: Band) -> Int {
    switch b {
    case .ghz24:   return 222   // amber
    case .ghz5:    return 75    // blue
    case .ghz6:    return 141   // violet
    case .unknown: return 245
    }
}

// MARK: - Display-width-aware text layout
//
// Terminal cells, not grapheme counts: CJK/emoji glyphs occupy two columns but
// count as one Character, so padding by `.count` misaligns the table. These
// helpers measure and truncate by display width instead.

/// Wide / fullwidth scalar ranges (CJK, Hangul, fullwidth forms, emoji planes,
/// flags). File-scope so charDisplayWidth — called per character of every cell of
/// every frame — doesn't allocate this table on each call.
private let wideRanges: [ClosedRange<UInt32>] = [
    0x1100...0x115F, 0x2329...0x232A, 0x2E80...0x303E, 0x3041...0x33FF,
    0x3400...0x4DBF, 0x4E00...0x9FFF, 0xA000...0xA4CF, 0xAC00...0xD7A3,
    0xF900...0xFAFF, 0xFE10...0xFE19, 0xFE30...0xFE6F, 0xFF00...0xFF60,
    0xFFE0...0xFFE6, 0x1F1E6...0x1F1FF, 0x1F300...0x1FAFF, 0x1F900...0x1F9FF,
    0x20000...0x3FFFD,
]

/// Approximate East-Asian display width of a single Character (0/1/2 cells).
func charDisplayWidth(_ c: Character) -> Int {
    // A Character is a grapheme cluster of ≥1 scalar, so .first is never nil; the
    // base (first) scalar decides the cell width.
    let s = c.unicodeScalars.first!
    let v = s.value
    if v == 0 { return 0 }
    // An emoji-presentation selector (VS16) or keycap mark after the base promotes even
    // a narrow or ASCII base to a 2-cell emoji: "❤️" is U+2764 + VS16, "1️⃣" is "1" +
    // VS16 + U+20E3. Checked before the fast path, which would call "1️⃣" one cell.
    if c.unicodeScalars.dropFirst().contains(where: { $0.value == 0xFE0F || $0.value == 0x20E3 }) { return 2 }
    // Fast path: everything below U+0300 (ASCII, Latin-1, Latin Extended) is one
    // cell — the first combining mark is U+0300 and the first wide range U+1100 —
    // so the bulk of real SSIDs skip the Unicode property lookup below entirely.
    if v < 0x300 { return 1 }
    // Zero-width: combining marks of ANY script (Mn/Me — accents, Hebrew/Arabic
    // points, variation selectors, …) plus the zero-width format scalars.
    let cat = s.properties.generalCategory
    if cat == .nonspacingMark || cat == .enclosingMark { return 0 }
    if (0x200B...0x200F).contains(v) || v == 0xFEFF { return 0 }
    // Emoji whose DEFAULT presentation is emoji (☕ ⚡ ✅ ⭐ …) carry no selector and sit
    // outside wideRanges, but UAX #11 makes every Emoji_Presentation scalar Wide.
    if s.properties.isEmojiPresentation { return 2 }
    for r in wideRanges where r.contains(v) { return 2 }
    return 1
}

func displayWidth(_ s: String) -> Int { s.reduce(0) { $0 + charDisplayWidth($1) } }

/// Truncate to at most `n` display columns without splitting a grapheme.
func truncateToWidth(_ s: String, _ n: Int) -> String {
    var w = 0, out = ""
    for ch in s {
        let cw = charDisplayWidth(ch)
        if w + cw > n { break }
        out.append(ch); w += cw
    }
    return out
}

/// Left-justify to `n` display columns (pad right with spaces, truncate if longer).
func padTo(_ s: String, _ n: Int) -> String {
    let w = displayWidth(s)
    if w <= n { return s + String(repeating: " ", count: n - w) }
    let t = truncateToWidth(s, n)
    return t + String(repeating: " ", count: max(0, n - displayWidth(t)))
}

/// Right-justify to `n` display columns (pad left with spaces, truncate if longer).
func padLeft(_ s: String, _ n: Int) -> String {
    let w = displayWidth(s)
    if w <= n { return String(repeating: " ", count: n - w) + s }
    let t = truncateToWidth(s, n)
    return String(repeating: " ", count: max(0, n - displayWidth(t))) + t
}

/// The bytes that paint one frame: clear + home when `clear` (the size changed), else
/// just home, then every row with its old content erased FIRST. An erase-to-end (`ESC[K`
/// or `ESC[J`) sent after a row exactly as wide as the terminal finds the cursor parked on
/// the last column (pending wrap) and erases that cell — the newest Trend sample at 96–105
/// columns, the end of every full-width rule. draw() pads `rows` to the full screen
/// height, so nothing below the last row needs clearing.
func frameBytes(_ rows: [String], clear: Bool) -> String {
    (clear ? "\u{1B}[2J\u{1B}[H" : "\u{1B}[H") + rows.map { "\u{1B}[2K" + $0 }.joined(separator: "\r\n")
}

// MARK: - ANSI styling, palette & clipping
//
// The SGR wrappers, the UI palette and the escape-aware clipper: pure string work, so it
// lives under the coverage gate. The terminal-capability half (truecolor gradients, the
// signal bar) is an extension in main.swift, because it reads the environment.

enum Ansi {
    /// Set once in main() before any other thread exists, read-only afterwards —
    /// hence exempt from the Swift 6 global-state check.
    nonisolated(unsafe) static var enabled = true
    static func wrap(_ s: String, _ code: String) -> String {
        enabled ? "\u{1B}[\(code)m\(s)\u{1B}[0m" : s
    }
    static func bold(_ s: String) -> String { wrap(s, "1") }
    static func dim(_ s: String) -> String { wrap(s, "2") }
    static func fg256(_ s: String, _ c: Int) -> String { wrap(s, "38;5;\(c)") }
    static func bg256(_ s: String, _ c: Int) -> String { wrap(s, "48;5;\(c)") }
    static func fgRGB(_ s: String, _ c: RGB) -> String { wrap(s, "38;2;\(c.r);\(c.g);\(c.b)") }
}

/// Named 256-colour palette for UI chrome. (Signal-quality colours live in
/// signalColorCode; channel-map congestion colours in loadColor.)
enum Pal {
    static let badgeFg = 231, badgeBg = 25   // "wifiscan" badge
    static let label = 244                   // dim field labels & minor marks (DFS, hidden)
    static let value = 252                   // field values (iface, SSID, …)
    static let text = 250                    // neutral text (table header, rec tags)
    static let heading = 39                  // channel-map band headings
    static let accent = 47                   // recommendations heading / authorized
    static let best = 46                     // highlighted cleanest channel
    static let warn = 208                    // permission warning / not-authorized
    static let error = 196                   // scan errors
    static let scanning = 226                // scanning spinner
}

/// Channel-map bar colour by congestion fraction (0 = quiet → 1 = busiest channel
/// in the band), so the bar's colour and length tell the same story.
func loadColor(_ frac: Double) -> Int {
    switch frac {
    case ..<0.20: return 46     // green — quiet
    case ..<0.45: return 82
    case ..<0.70: return 226    // yellow
    case ..<0.88: return 208    // orange
    default:      return 196    // red — most congested
    }
}

/// Clip a possibly-ANSI-coloured string to `cols` visible terminal cells,
/// copying escape sequences verbatim and re-appending a reset if truncated so
/// colour can't bleed past the cut.
func clipAnsi(_ s: String, _ cols: Int) -> String {
    if cols <= 0 { return "" }
    var out = "", width = 0, truncated = false
    var i = s.startIndex
    while i < s.endIndex {
        let c = s[i]
        if c == "\u{1B}" {                       // copy the whole escape sequence
            out.append(c)
            var j = s.index(after: i)
            while j < s.endIndex {
                let e = s[j]; out.append(e); j = s.index(after: j)
                if e.isLetter { break }
            }
            i = j
            continue
        }
        let cw = charDisplayWidth(c)
        if width + cw > cols { truncated = true; break }
        out.append(c); width += cw
        i = s.index(after: i)
    }
    if truncated && Ansi.enabled { out += "\u{1B}[0m" }
    return out
}

// MARK: - Keyboard / mouse input (escape sequences)

/// A decoded mouse report (SGR 1006). `col`/`row` are 1-based screen cells.
struct MouseEvent: Equatable { let button: Int; let col: Int; let row: Int; let press: Bool }

/// One unit of input: a single-key command, a mouse report, or nothing this tick.
enum Input: Equatable { case key(Character), mouse(MouseEvent), none }

/// True for the byte that ends a CSI sequence (`ESC [ … final`, final in 0x40–0x7E). The
/// reader drains up to it — the WHOLE sequence, not a fixed byte count — so a mouse
/// report's digits can never leak out as stray single-key commands.
func isCSIFinal(_ b: UInt8) -> Bool { (0x40...0x7E).contains(b) }

/// Decode the body of a CSI / SS3 sequence (everything after `ESC [` or `ESC O`, final
/// byte included): an SGR mouse report `< b ; x ; y` + `M` (press) / `m` (release), or an
/// arrow / paging key as its letter twin (↑ k, ↓ j, PgUp u, PgDn d). The TUI has no text
/// field, so a synthesised key can never be typed into one; these used to be drained and
/// dropped, so ↓ did nothing. Anything else decodes to nothing.
func decodeCSI(_ body: [UInt8]) -> Input {
    if let first = body.first, first == 0x3C /* < */,
       let final = body.last, final == 0x4D /* M */ || final == 0x6D /* m */ {
        let nums = String(decoding: body.dropFirst().dropLast(), as: UTF8.self)
            .split(separator: ";").compactMap { Int($0) }
        if nums.count == 3 {
            return .mouse(MouseEvent(button: nums[0], col: nums[1], row: nums[2], press: final == 0x4D))
        }
        return .none
    }
    switch body {
    case [0x41]:       return .key("k")   // ↑
    case [0x42]:       return .key("j")   // ↓
    case [0x35, 0x7E]: return .key("u")   // PgUp  (ESC [ 5 ~)
    case [0x36, 0x7E]: return .key("d")   // PgDn  (ESC [ 6 ~)
    default:           return .none
    }
}

// MARK: - Terminal-safe SSID display
//
// SSIDs arrive from the radio as arbitrary bytes — a hostile access point can name
// itself with ANSI escape sequences, carriage returns, etc. Printing such a name raw
// would let it move the cursor, recolour or clear the terminal, or corrupt the table
// layout. So every SSID is run through sanitizeSSID before it reaches the screen — and
// before it reaches the `--json` `ssid` too: JSONEncoder escapes C0 but not C1 or Cf, so
// `jq -r` would hand an 8-bit CSI straight to the terminal. The bytes as broadcast stay
// available in the JSON `ssidHex` (see NetworkJSON).

/// Replace C0 control characters (incl. ESC, CR, LF, TAB), DEL, C1 controls, the
/// line/paragraph separators and every Unicode format (Cf) scalar with a visible
/// middle-dot placeholder. Cf covers the bidi overrides/isolates that reorder the rest
/// of the row, and invisible scalars such as the word joiner (U+2060) that a terminal
/// paints in 0 columns while charDisplayWidth counts 1, which shifted every column to
/// the right of the SSID. Width-preserving — one display cell per replaced scalar — so
/// table columns stay aligned. Printable text (including the `‹hidden›` marker and
/// CJK/emoji names) passes through untouched.
func sanitizeSSID(_ s: String) -> String {
    let placeholder: Unicode.Scalar = "\u{00B7}"      // · — unambiguously one cell wide
    var out = String.UnicodeScalarView()
    for scalar in s.unicodeScalars {
        let v = scalar.value
        if v < 0x20 || v == 0x7F || (0x80...0x9F).contains(v)
            || scalar.properties.generalCategory == .format || (0x2028...0x2029).contains(v) {
            out.append(placeholder)
        } else {
            out.append(scalar)
        }
    }
    return String(out)
}

// MARK: - Scan-helper control dir
//
// `--scan-daemon <dir>` is an INTERNAL flag: the front-end creates a control dir under
// the temp dir and passes it to the helper it launches via `open`. The helper *deletes*
// that dir when the front-end stops heart-beating, so the argument must never be taken
// on trust — it is documented in the README, so `wifiscan --scan-daemon ~/Desktop` is a
// plausible thing to type and used to wipe that directory ~5 s later.

/// True when `path` has the exact shape HelperClient creates:
/// `<tempRoot>/wifiscan-daemon` or `<tempRoot>/wifiscan-daemon-<pid>`, optionally with a
/// trailing slash. Compared component-wise, so trailing/doubled separators and `..`
/// traversal can't smuggle a path past a plain prefix test. Anything else is refused by
/// main() with a usage error instead of being removed.
func isDaemonControlDir(_ path: String, tempRoot: String) -> Bool {
    guard path.hasPrefix("/"), tempRoot.hasPrefix("/") else { return false }
    let parts = path.split(separator: "/", omittingEmptySubsequences: true)
    let rootParts = tempRoot.split(separator: "/", omittingEmptySubsequences: true)
    // Exactly one component below the temp root — not the root itself, not nested.
    guard parts.count == rootParts.count + 1, Array(parts.dropLast()) == Array(rootParts) else {
        return false
    }
    let name = parts[parts.count - 1]
    guard name.hasPrefix("wifiscan-daemon") else { return false }
    let rest = name.dropFirst("wifiscan-daemon".count)
    if rest.isEmpty { return true }                     // the no-pid fallback dir
    guard rest.hasPrefix("-") else { return false }     // e.g. "wifiscan-daemonX"
    let pid = rest.dropFirst()
    return !pid.isEmpty && pid.unicodeScalars.allSatisfy { (48...57).contains($0.value) }
}

// MARK: - Passive Wi-Fi Risk & Anomaly Engine (Whitehat / Security mode)

private let defaultSSIDPrefixes = [
    "netgear", "tp-link_", "linksys", "asus", "direct-", "xfinitywifi",
    "spectrumsetup-", "myspectrumwifi", "fritz!box", "d-link", "belkin", "arris-", "orbi",
]

/// True when the SSID matches common factory-default consumer router / ISP naming patterns.
func isDefaultSSID(_ ssid: String) -> Bool {
    let low = ssid.lowercased()
    return defaultSSIDPrefixes.contains { low.hasPrefix($0) }
}

/// True when an SSID mixes ASCII Latin letters with Cyrillic or Greek scalars (Unicode homoglyph spoofing).
func hasMixedScriptHomoglyph(_ s: String) -> Bool {
    var hasLatin = false, hasConfusable = false
    for sc in s.unicodeScalars {
        let v = sc.value
        if (0x41...0x5A).contains(v) || (0x61...0x7A).contains(v) { hasLatin = true }
        if (0x0370...0x03FF).contains(v) || (0x0400...0x04FF).contains(v) { hasConfusable = true }
    }
    return hasLatin && hasConfusable
}

/// 256-colour code for a risk level tag (CRIT / HIGH / MED / LOW / OK).
func riskLevelColor(_ level: String) -> Int {
    switch level {
    case "CRIT": return 196
    case "HIGH": return 208
    case "MED":  return 226
    case "LOW":  return 75
    default:     return 46
    }
}

/// Compact WPS column indicator for Security mode table.
func wpsShortLabel(_ wps: WPSInfo?) -> String {
    guard let wps = wps else { return "—" }
    if wps.locked == true { return "lock" }
    return wps.pinEnabled ? "PIN!" : "on"
}

/// Compact PMF (802.11w) column indicator for Security mode table.
func pmfShortLabel(_ pmf: String?) -> String {
    switch pmf {
    case "required": return "req"
    case "capable":  return "cap"
    case "disabled": return "off"
    default:         return "—"
    }
}

/// Evaluate passive security risks and cross-AP Evil Twin / spoofing anomalies for one BSS.
func assessNetwork(_ b: BSS, peers: [BSS] = []) -> RiskReport {
    var findings: [RiskFinding] = []
    var rawScore = 0
    func add(_ sev: RiskSeverity, _ pts: Int, _ code: String, _ title: String, _ detail: String) {
        findings.append(RiskFinding(severity: sev, code: code, title: title, detail: detail))
        rawScore += pts
    }

    let ciphers = b.beacon?.ciphers ?? []
    let akms = b.beacon?.akms ?? []

    // 1. Crypto & authentication weaknesses
    if b.security == "Open" {
        add(.critical, 55, "OPEN", "Open (unencrypted) network",
            "Traffic travels in cleartext without OWE; vulnerable to passive sniffing and MITM.")
    }
    if b.security == "WEP" || b.security == "dWEP" || ciphers.contains("WEP-40") || ciphers.contains("WEP-104") {
        add(.critical, 55, "WEP", "Broken WEP encryption",
            "WEP keys can be recovered in minutes via IV/FMS/PTW attacks.")
    }
    if b.security == "WPA" || b.security == "WPA-E" || b.beacon?.wpa1 == true {
        add(.high, 35, "WPA1", "Legacy WPA1 enabled",
            "WPA1 uses deprecated RC4/TKIP primitives and expands downgrade attack surface.")
    }
    if ciphers.contains("TKIP") {
        add(.high, 30, "TKIP", "Deprecated TKIP cipher advertised",
            "RSN advertises TKIP; disable TKIP and enforce CCMP-128 / GCMP-256 only.")
    }
    if b.security == "WPA2" {
        add(.medium, 15, "WPA2-PSK", "WPA2-PSK without WPA3/SAE",
            "Susceptible to offline 4-way handshake / PMKID dictionary cracking.")
    }
    if b.security == "WPA2/3" {
        add(.low, 8, "WPA3-DOWNGRADE", "WPA2/WPA3 transition mode",
            "Dual PSK+SAE mode permits downgrade attacks against clients that still allow WPA2-PSK.")
    }
    if akms.contains("802.1X") && !akms.contains("802.1X-SHA256") && !akms.contains("SuiteB-192") {
        add(.low, 8, "EAP-SHA1", "Enterprise 802.1X uses SHA-1 AKM",
            "Prefer 802.1X-SHA256 or WPA3-Enterprise Suite-B-192 where clients support it.")
    }

    // 2. Management frame & attack surface exposure
    if b.beacon?.pmf == "disabled" {
        add(.medium, 18, "NO-PMF", "PMF (802.11w) disabled",
            "Unprotected management frames allow spoofed deauth/disassoc DoS and forced evil-twin roams.")
    }
    if let wps = b.beacon?.wps {
        if wps.pinEnabled && wps.locked != true {
            add(.high, 30, "WPS-PIN", "WPS PIN enabled and unlocked",
                "Exposed to offline Pixie-Dust and online WPS PIN brute-force attacks.")
        } else if wps.locked != true {
            add(.medium, 15, "WPS-ACTIVE", "WPS enabled and unlocked",
                "WPS increases AP attack surface; disable WPS unless strictly required.")
        } else {
            add(.low, 5, "WPS-LOCKED", "WPS present (locked)",
                "AP setup is locked, but WPS IE remains advertised in beacons.")
        }
        let leaked = [wps.manufacturer, wps.modelName, wps.modelNumber, wps.deviceName].compactMap { $0 }
        if !leaked.isEmpty {
            add(.low, 6, "WPS-LEAK", "WPS beacon leaks hardware identity",
                "Broadcasts: \(leaked.joined(separator: " / ")) — aids targeting known firmware CVEs.")
        }
    }
    if b.ibss == true {
        add(.high, 25, "IBSS", "Ad-hoc (IBSS) network",
            "Peer-to-peer wireless mode; rare in legitimate infrastructure and common in rogue setups.")
    }

    // 3. Evil Twin, rogue AP & spoofing anomalies (cross-AP correlation)
    if !b.hidden {
        if sanitizeSSID(b.ssid) != b.ssid {
            add(.high, 30, "SSID-CONTROL", "Control/bidi characters in SSID",
                "SSID contains control or Unicode format scalars used in terminal injection or visual spoofing.")
        }
        if hasMixedScriptHomoglyph(b.ssid) {
            add(.high, 30, "SSID-HOMOGLYPH", "Mixed-script homoglyph SSID",
                "Mixes Latin with Cyrillic/Greek characters — strong indicator of a lookalike spoof.")
        }
        let sameSSID = peers.filter { !$0.hidden && $0.ssid == b.ssid }
        if sameSSID.contains(where: { $0.security != b.security }) {
            let secs = Set(sameSSID.map(\.security)).sorted().joined(separator: " vs ")
            add(.critical, 50, "EVIL-TWIN-SEC", "Security mismatch on shared SSID",
                "APs advertising '\(sanitizeSSID(b.ssid))' disagree on security (\(secs)) — Evil Twin indicator.")
        }
        let profileDiff = sameSSID.contains { p in
            (p.beacon?.pmf != nil && b.beacon?.pmf != nil && p.beacon?.pmf != b.beacon?.pmf)
                || (p.effectiveCountry != nil && b.effectiveCountry != nil && p.effectiveCountry != b.effectiveCountry)
        }
        if profileDiff {
            add(.medium, 20, "EVIL-TWIN-PROFILE", "Beacon profile mismatch on shared SSID",
                "APs sharing '\(sanitizeSSID(b.ssid))' advertise conflicting PMF or country settings.")
        }
        let norm = b.ssid.trimmingCharacters(in: .whitespaces).lowercased()
        if !norm.isEmpty, peers.contains(where: {
            !$0.hidden && $0.ssid != b.ssid && $0.ssid.trimmingCharacters(in: .whitespaces).lowercased() == norm
        }) {
            add(.high, 30, "SSID-LOOKALIKE", "Lookalike SSID clone detected",
                "Another nearby network has an identical name differing only in case or leading/trailing spaces.")
        }
    }
    let oddInterval = b.beaconInterval.map { $0 != 100 } ?? false
    let sparseIEs = b.beacon.map { $0.ieCount > 0 && $0.ieCount <= 3 } ?? false
    if oddInterval || sparseIEs {
        add(.medium, 15, "ANOMALOUS-BEACON", "Anomalous beacon fingerprint",
            "Non-standard beacon interval or unusually minimal IE count (common in rogue AP toolkits).")
    }

    // 4. Recon & hardening info leaks
    if let ap = b.beacon?.apName {
        add(.info, 2, "AP-NAME-LEAK", "AP hostname broadcast in beacon",
            "Cisco CCX IE 133 exposes internal AP name '\(sanitizeSSID(ap))'.")
    }
    if b.hidden {
        add(.info, 2, "HIDDEN", "Hidden SSID",
            "Hiding SSID provides no real security and causes clients to actively probe for the name.")
    } else if isDefaultSSID(b.ssid) {
        add(.info, 2, "DEFAULT-SSID", "Factory-default vendor/ISP SSID",
            "Default naming often correlates with unchanged router defaults or ISP guest portals.")
    }

    findings.sort { $0.severity > $1.severity }
    let score = min(100, rawScore)
    let maxSev = findings.first?.severity
    let level: String
    if score >= 60 || maxSev == .critical { level = "CRIT" }
    else if score >= 35 || maxSev == .high { level = "HIGH" }
    else if score >= 15 { level = "MED" }
    else if score > 0 { level = "LOW" }
    else { level = "OK" }

    let grade: String
    if score == 0 { grade = "A" }
    else if score < 15 { grade = "B" }
    else if score < 35 { grade = "C" }
    else if score < 60 { grade = "D" }
    else { grade = "F" }

    return RiskReport(score: score, level: level, grade: grade, maxSeverity: maxSev, findings: findings)
}

/// Attach cross-AP risk assessments to every network in a scan.
func enrichRisks(_ nets: [BSS]) -> [BSS] {
    nets.map { n in
        var copy = n
        copy.risk = assessNetwork(n, peers: nets)
        return copy
    }
}

/// One-line live Security summary + Evil Twin alert lines for the TUI bottom panel in Security mode.
func formatSecuritySummary(_ nets: [BSS]) -> [String] {
    var crit = 0, high = 0, med = 0, low = 0, okCount = 0
    var evilSSIDs: [String] = []
    for n in nets {
        let r = n.risk ?? assessNetwork(n, peers: nets)
        switch r.level {
        case "CRIT": crit += 1
        case "HIGH": high += 1
        case "MED":  med += 1
        case "LOW":  low += 1
        default:     okCount += 1
        }
        if r.hasEvilTwin {
            appendUnique(sanitizeSSID(n.ssid), to: &evilSSIDs)
        }
    }
    var out = [
        Ansi.bold(Ansi.fg256("Security overview", Pal.error))
            + "  " + Ansi.bold(Ansi.fg256("CRIT \(crit)", 196))
            + "  " + Ansi.bold(Ansi.fg256("HIGH \(high)", 208))
            + "  " + Ansi.fg256("MED \(med)", 226)
            + "  " + Ansi.fg256("LOW \(low)", 75)
            + "  " + Ansi.fg256("OK \(okCount)", 46)
    ]
    if !evilSSIDs.isEmpty {
        out.append("  " + Ansi.bold(Ansi.fg256("⚠ EVIL TWIN / SPOOFING ALERT:", 196))
            + " " + Ansi.fg256(evilSSIDs.joined(separator: ", "), Pal.value))
    } else {
        out.append("  " + Ansi.dim("no Evil Twin / lookalike SSID anomalies detected in current scan · press Enter on any row for full findings"))
    }
    return out
}

/// Prioritized CLI security audit report (`wifiscan --audit` / `wifiscan --once --security`).
func formatAuditReport(_ nets: [BSS], connSSID: String? = nil) -> [String] {
    let enriched = nets.map { n -> BSS in
        if n.risk != nil { return n }
        var copy = n
        copy.risk = assessNetwork(n, peers: nets)
        return copy
    }
    let ranked = sortNets(enriched, by: .risk, ascending: false)
    var out = formatSecuritySummary(ranked)

    let risky = ranked.filter { !$0.risk!.findings.isEmpty }
    if risky.isEmpty {
        out.append("")
        out.append(Ansi.fg256("No security findings across \(ranked.count) network\(ranked.count == 1 ? "" : "s").", Pal.best))
        return out
    }

    for n in risky {
        let r = n.risk!
        let connected = connSSID != nil && !n.hidden && n.ssid == connSSID
        let mark = connected ? "▸ " : ""
        let lvl = Ansi.bold(Ansi.fg256(padTo(r.level, 4), riskLevelColor(r.level)))
        out.append("")
        out.append("\(lvl) \(Ansi.bold("\(r.score)/100 (\(r.grade))"))  "
            + Ansi.bold(Ansi.fg256(mark + sanitizeSSID(n.ssid), connected ? Pal.accent : Pal.heading))
            + Ansi.dim("  ch \(n.channelLabel) · \(n.band.longLabel) · \(n.rssi) dBm · \(n.security) · PMF \(pmfShortLabel(n.beacon?.pmf)) · WPS \(wpsShortLabel(n.beacon?.wps))"))
        for f in r.findings {
            let tag = Ansi.bold(Ansi.fg256("[\(f.severity.label)]", f.severity.colorCode))
            out.append("    \(tag) \(f.code) — \(f.title)")
            out.append("      " + Ansi.dim(f.detail))
        }
    }
    return out
}

// MARK: - JSON output (--json array element)

/// Lowercase, unseparated hex of a byte run.
func hexString(_ bytes: [UInt8]) -> String { bytes.map { String(format: "%02x", $0) }.joined() }

private func nonEmpty(_ list: [String]?) -> [String]? {
    guard let l = list, !l.isEmpty else { return nil }
    return l
}

private func offsetLabel(_ off: Int?) -> String? {
    guard let off = off else { return nil }
    if off > 0 { return "above" }
    if off < 0 { return "below" }
    return "none"
}

/// Format a data rate cleanly (`54 Mbps` for whole numbers, `5.5 Mbps` for fractional).
func formatRateMbps(_ mbps: Double) -> String {
    mbps.rounded() == mbps ? "\(Int(mbps)) Mbps" : String(format: "%.1f Mbps", mbps)
}

/// One network as `--json` prints it. Optional fields are omitted when absent (synthesized
/// Encodable uses encodeIfPresent). When `securityMode` is true (`--json --security`),
/// full passive risk scoring, findings, WPS TLV details, and WPA1 status are included.
struct NetworkJSON: Encodable {
    let ts: String
    let version: String
    let ssid: String
    let ssidHex: String?
    let bssid: String?
    let apName: String?
    let rssi: Int
    let noise: Int?
    let snr: Int?
    let channel: Int
    let band: String
    let widthMHz: Int
    let centerFreqMHz: Int?
    let freqSpanMHz: [Int]?
    let dfs: Bool
    let secondaryOffset: String?
    let security: String
    let pmf: String?
    let ciphers: [String]?
    let akms: [String]?
    let hidden: Bool
    let ibss: Bool?
    let wifiGen: String?
    let phyModes: [String]?
    let streams: Int?
    let bssColor: Int?
    let beaconIntervalMs: Int?
    let country: String?
    let utilization: Double?
    let stations: Int?
    let admissionCapacity: Int?
    let amendments: [String]?
    let vendors: [String]?
    let maxLegacyRateMbps: Double?
    let ieCount: Int?
    let ieBytes: Int?
    let ieIDs: [String]?
    // Security / Whitehat mode fields (nil unless securityMode == true)
    let wpa1: Bool?
    let wps: WPSInfo?
    let riskScore: Int?
    let riskLevel: String?
    let riskGrade: String?
    let findings: [RiskFinding]?

    init(_ b: BSS, ts: String, version: String, securityMode: Bool = false) {
        self.ts = ts
        self.version = version
        ssid = sanitizeSSID(b.ssid)
        ssidHex = b.hidden ? nil : hexString(Array(b.ssid.utf8))
        bssid = b.bssid
        apName = b.beacon?.apName.map(sanitizeSSID)
        rssi = b.rssi
        noise = b.noiseValid ? b.noise : nil
        snr = b.snr
        channel = b.channel
        band = b.band.longLabel
        widthMHz = b.widthMHz
        let fc = b.centerFreqMHz
        centerFreqMHz = fc > 0 ? Int(fc) : nil
        let span = b.freqSpan
        freqSpanMHz = fc > 0 ? [Int(span.lo), Int(span.hi)] : nil
        dfs = b.band == .ghz5 && ChannelPlan.isDFS(b.channel)
        secondaryOffset = offsetLabel(b.beacon?.secondaryOffset)
        security = b.security
        pmf = b.beacon?.pmf
        ciphers = nonEmpty(b.beacon?.ciphers)
        akms = nonEmpty(b.beacon?.akms)
        hidden = b.hidden
        ibss = b.ibss
        wifiGen = b.wifiGenRank > 0 ? b.wifiGenLong : nil
        phyModes = nonEmpty(b.phyModes)
        streams = b.maxStreams
        bssColor = b.beacon?.bssColor
        beaconIntervalMs = b.beaconInterval
        country = b.effectiveCountry
        utilization = b.utilization
        stations = b.stationCount
        admissionCapacity = b.beacon?.admissionCapacity
        amendments = nonEmpty(b.beacon?.amendments)
        vendors = nonEmpty(b.beacon?.vendors)
        maxLegacyRateMbps = b.beacon?.maxLegacyRateMbps
        ieCount = b.beacon?.ieCount
        ieBytes = b.beacon?.ieBytes
        ieIDs = nonEmpty(b.beacon?.ieIDs)
        if securityMode {
            let r = b.risk ?? assessNetwork(b)
            wpa1 = b.beacon?.wpa1 == true ? true : nil
            wps = b.beacon?.wps
            riskScore = r.score
            riskLevel = r.level
            riskGrade = r.grade
            findings = r.findings
        } else {
            wpa1 = nil; wps = nil; riskScore = nil; riskLevel = nil; riskGrade = nil; findings = nil
        }
    }
}

// MARK: - Full signal detail card (TUI inspector & --once --verbose)

/// Render every available attribute of a single Wi-Fi signal as aligned label/value rows.
/// In Normal mode, focuses on clean RF & setup info; in Security mode, surfaces risk score,
/// findings, WPS hardware leakage, and full RSN/beacon fingerprint at the top.
func formatNetworkDetail(_ b: BSS, connSSID: String? = nil,
                         history: [Int] = [], link: LinkInfo? = nil,
                         securityMode: Bool = false) -> [String] {
    let connected = connSSID != nil && !b.hidden && b.ssid == connSSID
    let safeSSID = sanitizeSSID(b.ssid)
    var tags: [String] = []
    if connected { tags.append("connected") }
    if b.hidden { tags.append("hidden") }
    if b.ibss == true { tags.append("IBSS / ad-hoc") }
    let tagSuffix = tags.isEmpty ? "" : "  " + Ansi.dim("[\(tags.joined(separator: " · "))]")
    var out = [Ansi.bold(Ansi.fg256((connected ? "▸ " : "") + safeSSID, connected ? Pal.accent : Pal.heading)) + tagSuffix]

    func row(_ label: String, _ value: String) {
        out.append("  " + Ansi.fg256(padTo(label, 16), Pal.label) + Ansi.fg256(value, Pal.value))
    }

    // Whitehat / Security assessment section at top in Security mode
    if securityMode {
        let r = b.risk ?? assessNetwork(b)
        let riskBadge = Ansi.bold(Ansi.fg256("\(r.level) \(r.score)/100 (Grade \(r.grade))", riskLevelColor(r.level)))
        out.append("  " + Ansi.fg256(padTo("Risk score", 16), Pal.label) + riskBadge)
        if r.findings.isEmpty {
            row("Findings", "none — no passive weaknesses detected")
        } else {
            for f in r.findings {
                let tag = Ansi.bold(Ansi.fg256("[\(f.severity.label)]", f.severity.colorCode))
                out.append("    \(tag) \(f.code) — \(f.title)")
                out.append("      " + Ansi.dim(f.detail))
            }
        }
        if let wps = b.beacon?.wps {
            var wParts: [String] = []
            if let cfg = wps.configured { wParts.append(cfg ? "configured" : "unconfigured") }
            if let lck = wps.locked { wParts.append(lck ? "locked" : "unlocked") }
            if wps.pinEnabled { wParts.append("PIN") }
            if wps.pbcEnabled { wParts.append("PBC") }
            row("WPS state", wParts.isEmpty ? "present" : wParts.joined(separator: " · "))
            let hw = [wps.manufacturer, wps.modelName, wps.modelNumber, wps.deviceName].compactMap { $0 }
            if !hw.isEmpty { row("WPS device", hw.joined(separator: " / ")) }
        }
        if b.beacon?.wpa1 == true { row("Legacy WPA1", "present (Vendor IE 00:50:F2:01)") }
    }

    if !b.hidden && safeSSID != b.ssid {
        row("SSID hex", hexString(Array(b.ssid.utf8)))
    }
    if let ap = b.beacon?.apName { row("AP name", sanitizeSSID(ap)) }
    if let mac = b.bssid { row("BSSID", mac) }
    if let cc = b.effectiveCountry { row("Country", cc) }

    // Signal & session history
    let noisePart = b.noiseValid ? "noise \(b.noise) dBm · SNR \(b.snr!) dB" : "noise unmeasured"
    row("Signal", "\(b.rssi) dBm  (\(noisePart))")
    if history.count > 1 {
        let lo = history.min()!, hi = history.max()!
        let avg = Int((Double(history.reduce(0, +)) / Double(history.count)).rounded())
        row("Session RSSI", "min \(lo) · avg \(avg) · max \(hi) dBm  \(sparkline(history))  (\(history.count) scans)")
    }

    // Radio & spectrum
    let dfsTag = (b.band == .ghz5 && ChannelPlan.isDFS(b.channel)) ? "  DFS" : ""
    let widthStr = b.widthMHz > 0 ? "\(b.widthMHz) MHz" : "unknown width"
    let fc = b.centerFreqMHz
    let freqPart: String
    if fc > 0 {
        let s = b.freqSpan
        freqPart = " · \(Int(fc)) MHz (\(Int(s.lo))–\(Int(s.hi)) MHz)"
    } else {
        freqPart = ""
    }
    row("Channel", "ch \(b.channelLabel) · \(b.band.longLabel) · \(widthStr)\(freqPart)\(dfsTag)")
    if let off = offsetLabel(b.beacon?.secondaryOffset), b.band == .ghz24, b.widthMHz > 20 {
        row("HT40 secondary", off)
    }
    if b.wifiGenRank > 0 {
        let nssPart = b.maxStreams.map { " · \($0) spatial stream\($0 == 1 ? "" : "s")" } ?? ""
        row("Standard", b.wifiGenLong + nssPart)
    }
    if let modes = nonEmpty(b.phyModes) { row("PHY modes", modes.joined(separator: ", ")) }
    if let rate = b.beacon?.maxLegacyRateMbps { row("Max legacy rate", formatRateMbps(rate)) }
    if let color = b.beacon?.bssColor { row("BSS color", "\(color) (802.11ax spatial reuse)") }
    if let bi = b.beaconInterval, bi > 0 { row("Beacon interval", "\(bi) ms") }

    // QBSS airtime & station load
    var qbssParts: [String] = []
    if let u = b.utilization { qbssParts.append("\(Int((u * 100).rounded()))% airtime") }
    if let st = b.stationCount { qbssParts.append("\(st) station\(st == 1 ? "" : "s")") }
    if let cap = b.beacon?.admissionCapacity { qbssParts.append("admission cap \(cap)") }
    if !qbssParts.isEmpty { row("QBSS load", qbssParts.joined(separator: " · ")) }

    // Security & roaming
    var secParts = [b.security]
    if let pmf = b.beacon?.pmf { secParts.append("PMF \(pmf)") }
    row("Security", secParts.joined(separator: " · "))
    if let ciphers = nonEmpty(b.beacon?.ciphers) { row("Ciphers", ciphers.joined(separator: ", ")) }
    if let akms = nonEmpty(b.beacon?.akms) { row("AKM suites", akms.joined(separator: ", ")) }
    if let amend = nonEmpty(b.beacon?.amendments) { row("Capabilities", amend.joined(separator: " · ")) }

    // Vendor & raw IEs
    if let vendors = nonEmpty(b.beacon?.vendors) { row("Vendor IEs", vendors.joined(separator: ", ")) }
    if let beacon = b.beacon {
        row("Beacon IEs", "\(beacon.ieCount) elements (\(beacon.ieBytes) B): \(beacon.ieIDs.joined(separator: ", "))")
    }

    // Active connected link telemetry
    if connected, let l = link {
        var parts: [String] = []
        if let tx = l.txRateMbps { parts.append("Tx \(formatRateMbps(tx))") }
        if let p = l.txPowerMW { parts.append("power \(p) mW") }
        if let phy = l.phyMode { parts.append("PHY \(phy)") }
        if let mac = l.hardwareAddress { parts.append("client MAC \(mac)") }
        if !parts.isEmpty { row("Active link", parts.joined(separator: " · ")) }
    }

    return out
}
