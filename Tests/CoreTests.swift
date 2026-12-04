// wifiscan core unit tests — dependency-free so they run under Command Line Tools
// alone (no XCTest/Xcode required). Build & run with `make test`, measure coverage
// with `make coverage`, or directly:
//
//   swiftc -parse-as-library Sources/wifiscan/Core.swift Tests/CoreTests.swift \
//       -o .build/wifiscan-tests && .build/wifiscan-tests
//
// Exit code is non-zero if any check fails. These tests are kept at 100% region
// coverage of Core.swift (enforced by `make coverage` / CI); when you add code to
// Core.swift, add a check here.

import Foundation

nonisolated(unsafe) var checks = 0, failures = 0   // single-threaded tally
func ok(_ cond: Bool, _ msg: String) {
    checks += 1
    if !cond { failures += 1; print("FAIL: \(msg)") }
}
func eq<T: Equatable>(_ a: T, _ b: T, _ msg: String) {
    checks += 1
    if a != b { failures += 1; print("FAIL: \(msg) — got \(a), want \(b)") }
}
func mk(_ ssid: String, _ rssi: Int, _ ch: Int, _ band: Band, _ w: Int = 20,
        noise: Int = 0, sec: String = "WPA2", hidden: Bool = false,
        util: Double? = nil) -> BSS {
    BSS(ssid: ssid, rssi: rssi, noise: noise, channel: ch, band: band,
        widthMHz: w, security: sec, hidden: hidden, utilization: util)
}
/// SSIDs of a sorted result, as one string, for compact ordering assertions.
func order(_ nets: [BSS]) -> String { nets.map { $0.ssid }.joined() }

@main enum CoreTests {
    static func main() {
        testBSS()
        testBands()
        testChannelPlan()
        testCongestion()
        testMargin()
        testSorting()
        testValueMaps()
        testQBSS()
        testBeaconIEs()
        testRisks()
        testSurvey()
        testGradients()
        testBars()
        testLayout()
        testSanitize()
        testDaemonDir()
        testNetworkJSON()
        testDetail()
        testAnsi()
        testReport()
        testCSI()
        testArguments()

        print("\(checks - failures)/\(checks) checks passed")
        exit(failures == 0 ? 0 : 1)
    }

    // MARK: BSS model

    static func testBSS() {
        // snr / noiseValid: only meaningful when macOS actually measured noise (<0).
        let measured = mk("x", -50, 36, .ghz5, noise: -90)
        ok(measured.snr == 40, "snr = rssi - noise when noise measured")
        ok(measured.noiseValid, "noiseValid true when noise < 0")
        let unmeasured = mk("x", -50, 36, .ghz5, noise: 0)
        ok(unmeasured.snr == nil, "snr nil when noise not measured (== 0)")
        ok(!unmeasured.noiseValid, "noiseValid false when noise == 0")

        // utilization defaults to nil when omitted from the memberwise init.
        let defaulted = BSS(ssid: "d", rssi: -50, noise: 0, channel: 1, band: .ghz24,
                            widthMHz: 20, security: "x", hidden: false)
        ok(defaulted.utilization == nil, "utilization defaults to nil")

        // linearPower = 10^(rssi/10): monotonic in rssi, exact at a round value.
        ok(mk("a", -40, 1, .ghz24).linearPower > mk("b", -50, 1, .ghz24).linearPower,
           "linearPower rises with rssi")
        ok(abs(mk("a", -40, 1, .ghz24).linearPower - 1e-4) < 1e-12, "linearPower = 10^(rssi/10)")

        // freqSpan across bands / widths.
        let s20 = mk("x", -50, 36, .ghz5, 20).freqSpan
        ok(s20.lo == 5170 && s20.hi == 5190, "freqSpan 5G ch36 20MHz = (5170,5190)")
        let s80 = mk("x", -50, 36, .ghz5, 80).freqSpan
        ok(s80.lo == 5170 && s80.hi == 5250, "freqSpan 5G ch36 80MHz = (5170,5250)")
        let s24 = mk("x", -50, 6, .ghz24, 20).freqSpan
        ok(s24.lo == 2427 && s24.hi == 2447, "freqSpan 2.4 ch6 20MHz = (2427,2447)")
        // HT40 is control ±10 plus a 20 MHz secondary above OR below: the envelope of both
        // placements is ±30, not a 40 MHz block centred on the control frequency.
        let s24b = mk("x", -50, 6, .ghz24, 40).freqSpan
        ok(s24b.lo == 2407 && s24b.hi == 2467, "freqSpan 2.4 ch6 40MHz = envelope of HT40+ and HT40− (2407,2467)")
        let s6 = mk("x", -50, 1, .ghz6, 80).freqSpan       // covers 6G ch [1,5,9,13]
        ok(s6.lo == 5945 && s6.hi == 6025, "freqSpan 6G ch1 80MHz = (5945,6025)")
        let s165 = mk("x", -50, 165, .ghz5, 80).freqSpan   // UNII-3/4 group [165,169,173,177]
        ok(s165.lo == 5815 && s165.hi == 5895, "freqSpan 5G ch165 80MHz = (5815,5895)")
        let s0 = mk("x", -50, 36, .ghz5, 0).freqSpan        // width 0 (unknown) → treated as 20
        ok(s0.lo == 5170 && s0.hi == 5190, "freqSpan unknown width treated as 20 MHz")
        let su = mk("x", -50, 0, .unknown, 20).freqSpan      // unknown band folds around centerFreq 0
        ok(su.lo == -10 && su.hi == 10, "freqSpan unknown band folds around 0")

        // energySpans: one full-share segment everywhere except a bonded 2.4 GHz AP, which
        // gets both HT40 placements at half weight (CoreWLAN hides the secondary offset).
        func spans(_ b: BSS) -> [[Double]] { b.energySpans.map { [$0.lo, $0.hi, $0.share] } }
        eq(spans(mk("x", -50, 36, .ghz5, 80)), [[5170, 5250, 1]], "5 GHz 80MHz → one segment, share 1")
        eq(spans(mk("x", -50, 6, .ghz24, 20)), [[2427, 2447, 1]], "2.4 GHz 20MHz → one segment, share 1")
        eq(spans(mk("x", -50, 6, .ghz24, 0)), [[2427, 2447, 1]], "2.4 GHz unknown width → 20 MHz, one segment")
        eq(spans(mk("x", -50, 1, .ghz24, 40)), [[2402, 2442, 0.5], [2382, 2422, 0.5]],
           "2.4 GHz ch1 HT40 → control + secondary above (2402–2442) or below (2382–2422), half each")
        eq(mk("x", -50, 1, .ghz24, 40).energySpans.map { $0.share }.reduce(0, +), 1, "HT40 shares sum to 1")

        // Exact HT40+ / HT40- from HT Operation IE (secondaryOffset +1 / -1).
        var htPlus = mk("hp", -50, 1, .ghz24, 40)
        htPlus.beacon = BeaconInfo(secondaryOffset: 1)
        ok(htPlus.freqSpan.lo == 2402 && htPlus.freqSpan.hi == 2442, "HT40+ exact freqSpan")
        eq(spans(htPlus), [[2402, 2442, 1]], "HT40+ exact energySpan share 1")
        eq(htPlus.channelLabel, "1+", "HT40+ channelLabel")
        var htMinus = mk("hm", -50, 11, .ghz24, 40)
        htMinus.beacon = BeaconInfo(secondaryOffset: -1)
        ok(htMinus.freqSpan.lo == 2432 && htMinus.freqSpan.hi == 2472, "HT40- exact freqSpan")
        eq(spans(htMinus), [[2432, 2472, 1]], "HT40- exact energySpan share 1")
        eq(htMinus.channelLabel, "11-", "HT40- channelLabel")
        var htNone = mk("hn", -50, 6, .ghz24, 40)
        htNone.beacon = BeaconInfo(secondaryOffset: 0)
        eq(htNone.channelLabel, "6", "HT40 secondaryOffset 0 → plain channel")
        eq(mk("x", -50, 6, .ghz24, 20).channelLabel, "6", "20 MHz → plain channel")
        eq(mk("x", -50, 36, .ghz5, 80).channelLabel, "36", "5 GHz → plain channel")

        // Enriched metadata accessors: effectiveCountry, stationCount, maxStreams, centerFreqMHz, wifiGen*.
        var rich = mk("r", -45, 36, .ghz5, 80)
        eq(rich.effectiveCountry, nil, "no country by default")
        eq(rich.stationCount, nil, "no stationCount by default")
        eq(rich.maxStreams, nil, "no maxStreams by default")
        eq(rich.centerFreqMHz, 5180, "centerFreqMHz delegates to Band.centerFreq")
        rich.country = "GB"
        eq(rich.effectiveCountry, "GB", "falls back to CWNetwork country")
        rich.beacon = BeaconInfo(stationCount: 12, country: "US", wifiGen: 7, maxStreams: 4)
        eq(rich.effectiveCountry, "US", "beacon IE country takes priority")
        eq(rich.stationCount, 12, "stationCount from beacon")
        eq(rich.maxStreams, 4, "maxStreams from beacon")
        eq(rich.wifiGenRank, 7, "wifiGenRank from beacon")
        eq(rich.wifiGenShort, "7", "wifiGenShort 7")
        eq(rich.wifiGenLong, "Wi-Fi 7 (802.11be)", "wifiGenLong 7")

        // wifiGen fallback via phyModes across every generation + 6E distinction.
        func genOf(_ modes: [String]?, band: Band = .ghz5) -> (Int, String, String) {
            var b = mk("g", -50, 36, band)
            b.phyModes = modes
            return (b.wifiGenRank, b.wifiGenShort, b.wifiGenLong)
        }
        ok(genOf(nil) == (0, "—", "—"), "nil phyModes → unknown")
        ok(genOf(["other"]) == (0, "—", "—"), "unrecognized phyModes → unknown")
        ok(genOf(["11be"]) == (7, "7", "Wi-Fi 7 (802.11be)"), "11be")
        ok(genOf(["11ax"], band: .ghz5) == (6, "6", "Wi-Fi 6 (802.11ax)"), "11ax on 5 GHz → Wi-Fi 6")
        ok(genOf(["11ax"], band: .ghz6) == (6, "6E", "Wi-Fi 6E (802.11ax)"), "11ax on 6 GHz → Wi-Fi 6E")
        ok(genOf(["11ac"]) == (5, "5", "Wi-Fi 5 (802.11ac)"), "11ac")
        ok(genOf(["11n"]) == (4, "4", "Wi-Fi 4 (802.11n)"), "11n")
        ok(genOf(["11g"]) == (3, "11g", "802.11g"), "11g")
        ok(genOf(["11a"]) == (2, "11a", "802.11a"), "11a")
        ok(genOf(["11b"]) == (1, "11b", "802.11b"), "11b")

        // LinkInfo & BeaconInfo Codable + Equatable.
        let emptyLink = LinkInfo()
        eq(emptyLink, LinkInfo(), "LinkInfo default equality")
        let fullLink = LinkInfo(txRateMbps: 866.7, txPowerMW: 25, rssi: -45, noise: -92,
                                channel: 36, band: .ghz5, widthMHz: 80, phyMode: "11ax",
                                countryCode: "US", hardwareAddress: "aa:bb:cc:dd:ee:ff")
        let linkBack = try! JSONDecoder().decode(LinkInfo.self, from: try! JSONEncoder().encode(fullLink))
        eq(linkBack, fullLink, "LinkInfo round-trips through JSON")

        // Codable: the scan helper ships BSS values back over JSON verbatim, so every
        // stored field must survive the trip (band as its raw Int, optional airtime).
        let wire = mk("Café 你好", -61, 100, .ghz5, 160, noise: -92, sec: "WPA2/3", hidden: true, util: 0.42)
        let json = try! JSONEncoder().encode(wire)
        let back = try! JSONDecoder().decode(BSS.self, from: json)
        ok(back.ssid == wire.ssid && back.rssi == -61 && back.noise == -92 && back.channel == 100
           && back.band == .ghz5 && back.widthMHz == 160 && back.security == "WPA2/3"
           && back.hidden && back.utilization == 0.42, "BSS round-trips through JSON")
        let noUtil = try! JSONDecoder().decode(BSS.self, from: Data(
            #"{"ssid":"x","rssi":-50,"noise":0,"channel":1,"band":1,"widthMHz":20,"security":"Open","hidden":false}"#.utf8))
        ok(noUtil.utilization == nil && noUtil.band == .ghz24 && noUtil.beacon == nil, "BSS decodes with optional fields absent")
    }

    // MARK: Band

    static func testBands() {
        // centerFreq
        eq(Band.centerFreq(.ghz24, 1), 2412, "2.4 ch1")
        eq(Band.centerFreq(.ghz24, 6), 2437, "2.4 ch6")
        eq(Band.centerFreq(.ghz24, 14), 2484, "2.4 ch14 (special)")
        eq(Band.centerFreq(.ghz5, 36), 5180, "5 ch36")
        eq(Band.centerFreq(.ghz5, 149), 5745, "5 ch149")
        eq(Band.centerFreq(.ghz5, 165), 5825, "5 ch165")
        eq(Band.centerFreq(.ghz6, 1), 5955, "6 ch1")
        eq(Band.centerFreq(.ghz6, 2), 5935, "6 ch2 (special low channel)")
        eq(Band.centerFreq(.ghz6, 5), 5975, "6 ch5")
        eq(Band.centerFreq(.unknown, 5), 0, "unknown band centerFreq = 0")

        // labels
        eq(Band.ghz24.label, "2.4", "label 2.4")
        eq(Band.ghz5.label, "5", "label 5")
        eq(Band.ghz6.label, "6", "label 6")
        eq(Band.unknown.label, "?", "label unknown")
        eq(Band.ghz24.longLabel, "2.4 GHz", "longLabel 2.4")
        eq(Band.ghz5.longLabel, "5 GHz", "longLabel 5")
        eq(Band.ghz6.longLabel, "6 GHz", "longLabel 6")
        eq(Band.unknown.longLabel, "?", "longLabel unknown")

        // from(raw)
        eq(Band.from(1), .ghz24, "from 1 → 2.4")
        eq(Band.from(2), .ghz5, "from 2 → 5")
        eq(Band.from(3), .ghz6, "from 3 → 6")
        eq(Band.from(0), .unknown, "from 0 → unknown")
        eq(Band.from(99), .unknown, "from invalid raw → unknown")
    }

    // MARK: ChannelPlan

    static func testChannelPlan() {
        // coveredChannels (bonding)
        eq(ChannelPlan.coveredChannels(band: .ghz5, control: 36, widthMHz: 20), [36], "5G 20MHz")
        eq(ChannelPlan.coveredChannels(band: .ghz5, control: 36, widthMHz: 40), [36, 40], "5G 40MHz @36")
        eq(ChannelPlan.coveredChannels(band: .ghz5, control: 44, widthMHz: 40), [44, 48], "5G 40MHz @44")
        eq(ChannelPlan.coveredChannels(band: .ghz5, control: 36, widthMHz: 80), [36, 40, 44, 48], "5G 80MHz @36")
        eq(ChannelPlan.coveredChannels(band: .ghz5, control: 149, widthMHz: 80), [149, 153, 157, 161], "5G 80MHz @149")
        eq(ChannelPlan.coveredChannels(band: .ghz5, control: 36, widthMHz: 160),
           [36, 40, 44, 48, 52, 56, 60, 64], "5G 160MHz @36")
        // UNII-3/4 tail: 165–177 bond too (an 80 MHz AP on 165 used to score as 20 MHz).
        eq(ChannelPlan.coveredChannels(band: .ghz5, control: 165, widthMHz: 40), [165, 169], "5G 40MHz @165")
        eq(ChannelPlan.coveredChannels(band: .ghz5, control: 177, widthMHz: 40), [173, 177], "5G 40MHz @177")
        eq(ChannelPlan.coveredChannels(band: .ghz5, control: 165, widthMHz: 80), [165, 169, 173, 177], "5G 80MHz @165")
        eq(ChannelPlan.coveredChannels(band: .ghz5, control: 132, widthMHz: 160), [132], "5G 160MHz @132 (no group → control)")
        eq(ChannelPlan.coveredChannels(band: .ghz5, control: 36, widthMHz: 240), [36], "5G unknown width → control only")
        eq(ChannelPlan.coveredChannels(band: .ghz6, control: 1, widthMHz: 40), [1, 5], "6G 40MHz @1")
        eq(ChannelPlan.coveredChannels(band: .ghz6, control: 1, widthMHz: 80), [1, 5, 9, 13], "6G 80MHz @1")
        eq(ChannelPlan.coveredChannels(band: .ghz6, control: 9, widthMHz: 40), [9, 13], "6G 40MHz @9")
        eq(ChannelPlan.coveredChannels(band: .ghz6, control: 2, widthMHz: 80), [2], "6G ch2 never bonded")
        eq(ChannelPlan.coveredChannels(band: .ghz6, control: 2, widthMHz: 20), [2], "6G ch2 20MHz")
        eq(ChannelPlan.coveredChannels(band: .ghz6, control: 37, widthMHz: 320),
           (0..<16).map { 1 + $0 * 4 }, "6G 320MHz (WiFi 7) @37 covers 16 slots from ch1")
        eq(ChannelPlan.coveredChannels(band: .ghz6, control: 0, widthMHz: 80), [0], "6G control < 1 → control only")
        eq(ChannelPlan.coveredChannels(band: .ghz24, control: 6, widthMHz: 40), [6], "2.4 GHz never bonded → control only")
        eq(ChannelPlan.coveredChannels(band: .unknown, control: 7, widthMHz: 80), [7], "unknown band → control only")

        // DFS classification
        ok(ChannelPlan.isDFS(52) && ChannelPlan.isDFS(100), "DFS channels")
        ok(!ChannelPlan.isDFS(36) && !ChannelPlan.isDFS(165), "non-DFS channels")
    }

    // MARK: Congestion analysis

    static func testCongestion() {
        // loads: overlap counting + energy weighting.
        let busy = [mk("a", -50, 36, .ghz5, 20), mk("b", -52, 36, .ghz5, 20)]
        let l = Analysis.loads(busy, band: .ghz5, candidates: [36, 40])
        eq(l[0].apCount, 2, "two APs overlap ch36")
        eq(l[1].apCount, 0, "adjacent ch40 (non-overlapping 20MHz) has no overlap")
        ok(l[0].strongest == -50, "strongest tracks the loudest overlapping AP")

        // An AP well above the candidate's span is excluded (overlap's lower-edge test).
        let mixed = [mk("low", -50, 36, .ghz5, 20), mk("high", -50, 161, .ghz5, 20)]
        eq(Analysis.loads(mixed, band: .ghz5, candidates: [36])[0].apCount, 1, "far AP excluded from ch36")

        // recommend: cleanest first.
        let rec = Analysis.recommend(busy, band: .ghz5, candidates: ChannelPlan.cand5NonDFS)
        ok(rec.first!.weighted == 0 && rec.first!.apCount == 0, "recommend picks a clean (zero-energy) channel")
        ok(rec.first!.channel != 36, "recommend does not pick the congested channel")
        eq(rec.first!.channel, 40, "recommend tie-breaks to lowest clean channel")

        // cleaner() ordering policy, exercised directly (so all three tie-break tiers
        // are covered — equal-energy/different-AP ties can't arise from integer dBm).
        let energetic = ChannelLoad(channel: 1, apCount: 1, weighted: 0.2, strongest: -50)
        let quiet = ChannelLoad(channel: 1, apCount: 1, weighted: 0.1, strongest: -60)
        ok(Analysis.cleaner(quiet, energetic), "less overlapping energy is cleaner")
        let oneAP = ChannelLoad(channel: 40, apCount: 1, weighted: 0.5, strongest: -50)
        let threeAP = ChannelLoad(channel: 36, apCount: 3, weighted: 0.5, strongest: -50)
        ok(Analysis.cleaner(oneAP, threeAP), "equal energy → fewer APs is cleaner")
        let chHi = ChannelLoad(channel: 44, apCount: 1, weighted: 0.5, strongest: -50)
        let chLo = ChannelLoad(channel: 36, apCount: 1, weighted: 0.5, strongest: -50)
        ok(!Analysis.cleaner(chHi, chLo), "equal energy & APs → lower channel is cleaner")

        // Partial-overlap weighting: an 80 MHz AP spreads its power over its span, so
        // a 20 MHz candidate inside it collects the width fraction (20/80) of the energy.
        let wide = mk("w", -50, 36, .ghz5, 80)
        let wl = Analysis.loads([wide], band: .ghz5, candidates: [36])
        ok(abs(wl[0].weighted - wide.linearPower * 0.25) < 1e-12, "80MHz AP → 1/4 energy on a 20MHz slot")
        eq(wl[0].apCount, 1, "wide AP still counts as one AP")

        // 2.4 GHz adjacent-channel: ch3 half-overlaps candidate 1 (10 of its 20 MHz).
        let adj = mk("adj", -50, 3, .ghz24)
        let al = Analysis.loads([adj], band: .ghz24, candidates: [1, 6, 11])
        ok(abs(al[0].weighted - adj.linearPower * 0.5) < 1e-12, "ch3 half-overlaps candidate 1")
        ok(al[1].weighted > 0 && al[2].weighted == 0, "ch3 bleeds into 6 but not 11")

        // HT40 in 2.4 GHz. An HT40+ AP on ch 1 occupies 2402–2442 MHz, so the ch 6 slot
        // (2427–2447) really sees 15 of its 40 MHz; a block centred on the control frequency
        // (2392–2432) gave it 5 and recommended ch 6 as clean. With the secondary's side
        // unknown, the above placement counts at half weight: 0.5 × 15/40 of the energy.
        let ht40 = mk("ht", -50, 1, .ghz24, 40)
        let hl = Analysis.loads([ht40], band: .ghz24, candidates: [1, 6, 11])
        ok(abs(hl[0].weighted - ht40.linearPower * 0.5) < 1e-12, "HT40 on ch1: control slot collects both placements' share (1/2)")
        ok(abs(hl[1].weighted - ht40.linearPower * 0.1875) < 1e-12, "HT40 on ch1: ch 6 gets 0.5 × 15/40 of the energy")
        ok(hl[1].weighted > ht40.linearPower * 5.0 / 40.0, "…more than the 5/40 the centred model gave it")
        eq(hl[1].apCount, 1, "HT40 AP counts once on ch 6, not once per placement")
        ok(hl[2].weighted == 0 && hl[2].apCount == 0, "HT40 on ch1 cannot reach ch 11")
        // Symmetric around the control channel, and the energy is conserved: the three
        // 20 MHz slots that tile the ±30 envelope (ch 2, 6, 10) collect all of it.
        let ht6 = mk("ht", -50, 6, .ghz24, 40)
        let sl = Analysis.loads([ht6], band: .ghz24, candidates: [1, 11, 2, 6, 10])
        ok(abs(sl[0].weighted - sl[1].weighted) < 1e-15 && sl[0].weighted > 0, "HT40 on ch6 bleeds equally into 1 and 11")
        ok(abs(sl[2].weighted + sl[3].weighted + sl[4].weighted - ht6.linearPower) < 1e-12,
           "HT40 energy over the slots tiling its envelope sums to the AP's power")
        // The ranking consequence: HT40 on ch 1 makes ch 11 the cleanest, and ch 6 is no
        // longer a near-tie with it.
        let rec24 = Analysis.recommend([ht40], band: .ghz24, candidates: ChannelPlan.cand24)
        eq(rec24.first!.channel, 11, "HT40 on ch1 → ch 11 recommended")
        ok(rec24[1].channel == 6 && rec24[1].weighted > 0, "…and ch 6 is ranked as busy, not clean")

        // QBSS airtime discounts mostly-idle APs (10% floor); unknown assumed busy.
        let idle = Analysis.loads([mk("i", -50, 36, .ghz5, util: 0.02)], band: .ghz5, candidates: [36])[0].weighted
        let half = Analysis.loads([mk("h", -50, 36, .ghz5, util: 0.5)], band: .ghz5, candidates: [36])[0].weighted
        let full = Analysis.loads([mk("u", -50, 36, .ghz5)], band: .ghz5, candidates: [36])[0].weighted
        let p = mk("u", -50, 36, .ghz5).linearPower
        ok(abs(idle - p * 0.1) < 1e-15, "idle AP floored at 10% airtime")
        ok(abs(half - p * 0.5) < 1e-15, "50% airtime halves the energy")
        ok(abs(full - p) < 1e-15, "unknown airtime assumed 100%")

        // Excluding your own SSID removes it from the load (but not others).
        let mine = mk("mine", -30, 36, .ghz5)
        let theirs = mk("theirs", -70, 36, .ghz5)
        let ex = Analysis.loads([mine, theirs], band: .ghz5, candidates: [36], excluding: ["mine"])[0]
        eq(ex.apCount, 1, "excluded SSID doesn't count as an AP")
        ok(abs(ex.weighted - theirs.linearPower) < 1e-15, "excluded SSID contributes no energy")
        let recEx = Analysis.recommend([mine], band: .ghz5, candidates: [36, 40], excluding: ["mine"])
        ok(recEx.first!.channel == 36 && recEx.first!.weighted == 0, "recommend honours exclusions")
    }

    // MARK: Recommendation margin labels

    static func testMargin() {
        eq(loadMarginLabel(0, best: 0), nil, "clean candidate → no tag")
        eq(loadMarginLabel(1e-6, best: 1e-6), nil, "equal to best → no tag")
        eq(loadMarginLabel(2e-6, best: 1e-6), "+3dB", "double the energy → +3dB")
        eq(loadMarginLabel(1e-5, best: 1e-6), "+10dB", "10x the energy → +10dB")
        eq(loadMarginLabel(0.5e-6, best: 1e-6), nil, "below best clamps to no tag")
        eq(loadMarginLabel(1e-6, best: 0), nil, "silent best → no tag (ap count tells the story)")
    }

    // MARK: Sorting

    static func testSorting() {
        // power: desc by rssi, tie-break by ssid asc; asc reverses.
        let pw = [mk("b", -50, 1, .ghz24), mk("a", -40, 6, .ghz24),
                  mk("c", -60, 11, .ghz24), mk("d", -40, 2, .ghz24)]
        eq(order(sortNets(pw, by: .power, ascending: false)), "adbc", "power desc, ties by ssid asc")
        eq(sortNets(pw, by: .power, ascending: true).first!.ssid, "c", "power asc → weakest first")
        // Ascending flips ONLY the primary key — ties still break the default way
        // (reversing the whole sorted array would flip the tie-breaks too).
        eq(order(sortNets(pw, by: .power, ascending: true)), "cbad", "power asc keeps ssid-asc ties")

        // snr: desc, tie-break by rssi, nil (unmeasured) last.
        let sn = [mk("a", -50, 36, .ghz5, noise: -90),  // snr 40
                  mk("b", -40, 36, .ghz5, noise: -80),  // snr 40 (tie → stronger rssi first)
                  mk("c", -50, 36, .ghz5, noise: -60),  // snr 10
                  mk("d", -50, 36, .ghz5, noise: 0)]    // snr nil
        eq(order(sortNets(sn, by: .snr, ascending: false)), "bacd", "snr desc, tie by rssi, nil last")
        // Drive netBefore in both argument orders so every SNR nil-coalescing path runs
        // deterministically (a single sort pass can't guarantee both orders for one pair).
        let measured = mk("m", -50, 36, .ghz5, noise: -90)   // snr 40
        let nilSnr = mk("z", -50, 36, .ghz5, noise: 0)       // snr nil → -999 sentinel
        ok(netBefore(measured, nilSnr, by: .snr), "measured SNR sorts before unmeasured")
        ok(!netBefore(nilSnr, measured, by: .snr), "unmeasured SNR sorts after measured")
        ok(netBefore(mk("a", -40, 36, .ghz5, noise: 0), mk("b", -50, 36, .ghz5, noise: 0), by: .snr),
           "equal (unmeasured) SNR → stronger RSSI first")

        // channel: asc, tie-break by rssi.
        let ch = [mk("a", -50, 11, .ghz24), mk("b", -40, 1, .ghz24), mk("c", -60, 1, .ghz24)]
        eq(order(sortNets(ch, by: .channel, ascending: false)), "bca", "channel asc, tie by rssi")
        eq(sortNets(ch, by: .channel, ascending: true).first!.channel, 11, "channel desc → highest first")

        // name: case-insensitive asc, tie-break by rssi.
        let nm = [mk("Bravo", -50, 1, .ghz24), mk("alpha", -40, 1, .ghz24), mk("ALPHA", -60, 1, .ghz24)]
        eq(order(sortNets(nm, by: .name, ascending: false)), "alphaALPHABravo", "name asc case-insensitive, tie by rssi")

        // band: asc by raw value, tie-break by rssi.
        let bd = [mk("a", -50, 36, .ghz5), mk("b", -40, 1, .ghz24), mk("c", -60, 1, .ghz24)]
        eq(order(sortNets(bd, by: .band, ascending: false)), "bca", "band asc, tie by rssi")

        // width: desc, tie-break by rssi.
        let wd = [mk("a", -50, 36, .ghz5, 80), mk("b", -40, 36, .ghz5, 160), mk("c", -60, 36, .ghz5, 160)]
        eq(order(sortNets(wd, by: .width, ascending: false)), "bca", "width desc, tie by rssi")

        // security: asc by label, tie-break by rssi.
        let se = [mk("a", -50, 1, .ghz24, sec: "WPA3"), mk("b", -40, 1, .ghz24, sec: "Open"),
                  mk("c", -60, 1, .ghz24, sec: "Open")]
        eq(order(sortNets(se, by: .security, ascending: false)), "bca", "security asc, tie by rssi")
        // Drive the string compare in both argument orders (a sort pass may only probe one).
        ok(netBefore(mk("o", -50, 1, .ghz24, sec: "Open"), mk("w", -50, 1, .ghz24, sec: "WPA3"), by: .security),
           "Open before WPA3")
        ok(!netBefore(mk("w", -50, 1, .ghz24, sec: "WPA3"), mk("o", -50, 1, .ghz24, sec: "Open"), by: .security),
           "WPA3 after Open")

        // util (QBSS load): desc, unknown last, tie by rssi. Drive netBefore in both
        // argument orders so the nil-coalescing sentinel paths run deterministically.
        let ut = [mk("a", -60, 1, .ghz24, util: 0.2), mk("b", -50, 1, .ghz24, util: 0.8),
                  mk("c", -40, 1, .ghz24), mk("d", -45, 1, .ghz24, util: 0.2)]
        eq(order(sortNets(ut, by: .util, ascending: false)), "bdac", "util desc, tie by rssi, unknown last")
        ok(netBefore(mk("m", -50, 1, .ghz24, util: 0.5), mk("n", -50, 1, .ghz24), by: .util),
           "known load sorts before unknown")
        ok(!netBefore(mk("n", -50, 1, .ghz24), mk("m", -50, 1, .ghz24, util: 0.5), by: .util),
           "unknown load sorts after known")
        ok(netBefore(mk("x", -40, 1, .ghz24, util: 0.3), mk("y", -50, 1, .ghz24, util: 0.3), by: .util),
           "equal load → stronger rssi first")

        // gen: Wi-Fi generation rank desc, tie by rssi.
        var g4 = mk("a", -50, 1, .ghz24); g4.beacon = BeaconInfo(wifiGen: 4)
        var g7 = mk("b", -60, 36, .ghz5); g7.beacon = BeaconInfo(wifiGen: 7)
        let g0 = mk("c", -40, 1, .ghz24)
        eq(order(sortNets([g4, g7, g0], by: .gen, ascending: false)), "bac", "gen desc: 7 > 4 > unknown")

        // stations: QBSS station count desc, unknown (-1) last.
        var s5 = mk("a", -50, 1, .ghz24); s5.beacon = BeaconInfo(stationCount: 5)
        var s12 = mk("b", -60, 1, .ghz24); s12.beacon = BeaconInfo(stationCount: 12)
        let sNil = mk("c", -40, 1, .ghz24)
        eq(order(sortNets([s5, s12, sNil], by: .stations, ascending: false)), "bac", "stations desc, unknown last")
        ok(netBefore(s5, sNil, by: .stations), "known stations sorts before unknown")
        ok(!netBefore(sNil, s5, by: .stations), "unknown stations sorts after known")

        // risk: passive risk score desc, unassessed (-1) last.
        var rLow = mk("a", -50, 1, .ghz24); rLow.risk = RiskReport(score: 10, level: "LOW", grade: "B", maxSeverity: .low, findings: [])
        var rCrit = mk("b", -60, 1, .ghz24); rCrit.risk = RiskReport(score: 80, level: "CRIT", grade: "F", maxSeverity: .critical, findings: [])
        let rNil = mk("c", -40, 1, .ghz24)
        eq(order(sortNets([rLow, rCrit, rNil], by: .risk, ascending: false)), "bac", "risk desc, unknown last")
        ok(netBefore(rLow, rNil, by: .risk), "assessed risk sorts before nil")
        ok(!netBefore(rNil, rLow, by: .risk), "nil risk sorts after assessed")

        // Total order: rows that tie on the key AND on name + signal (a mesh, a dual-band
        // AP) kept the scan's arbitrary order, so --json reordered them between runs.
        // Every remaining field now breaks the tie: input order must never show.
        let twins = [mk("Mesh", -50, 36, .ghz5, 80), mk("Mesh", -50, 1, .ghz24),
                     mk("Mesh", -50, 149, .ghz5, 80), mk("Mesh", -50, 36, .ghz5, 40),
                     mk("Mesh", -50, 36, .ghz5, 80, sec: "WPA3"), mk("Mesh", -50, 36, .ghz5, 80, noise: -90)]
        func sig(_ ns: [BSS]) -> String {
            ns.map { "\($0.channel)/\($0.band.rawValue)/\($0.widthMHz)/\($0.security)/\($0.noise)" }.joined(separator: " ")
        }
        for key in [SortKey.power, .snr, .channel, .name, .band, .width, .security, .util, .gen, .stations, .risk] {
            for asc in [false, true] {
                eq(sig(sortNets(twins, by: key, ascending: asc)),
                   sig(sortNets(Array(twins.reversed()), by: key, ascending: asc)),
                   "\(key.label) \(asc ? "asc" : "desc"): ties do not depend on scan order")
            }
        }
        // Each field of the final tie-break, in both argument orders.
        let base = mk("n", -50, 36, .ghz5, 80, noise: -90, util: 0.5)
        let differing: [(String, BSS)] = [
            ("ssid", mk("o", -50, 36, .ghz5, 80, noise: -90, util: 0.5)),
            ("channel", mk("n", -50, 40, .ghz5, 80, noise: -90, util: 0.5)),
            ("band", mk("n", -50, 36, .ghz6, 80, noise: -90, util: 0.5)),
            ("width", mk("n", -50, 36, .ghz5, 40, noise: -90, util: 0.5)),
            ("security", mk("n", -50, 36, .ghz5, 80, noise: -90, sec: "WPA3", util: 0.5)),
            ("noise", mk("n", -50, 36, .ghz5, 80, noise: -80, util: 0.5)),
            ("hidden", mk("n", -50, 36, .ghz5, 80, noise: -90, hidden: true, util: 0.5)),
            ("utilization", mk("n", -50, 36, .ghz5, 80, noise: -90, util: 0.2)),
            ("no utilization", mk("n", -50, 36, .ghz5, 80, noise: -90)),
        ]
        for (field, other) in differing {
            ok(netTieBreak(base, other, by: .channel), "\(field) breaks the tie (base first)")
            ok(!netTieBreak(other, base, by: .channel), "\(field) breaks the tie (other second)")
        }
        ok(!netTieBreak(base, base, by: .channel) && !netTieBreak(base, base, by: .power),
           "only identical rows tie")

        // SortKey labels
        eq(SortKey.power.label, "Power", "sortkey power label")
        eq(SortKey.snr.label, "SNR", "sortkey snr label")
        eq(SortKey.channel.label, "Channel", "sortkey channel label")
        eq(SortKey.name.label, "Name", "sortkey name label")
        eq(SortKey.band.label, "Band", "sortkey band label")
        eq(SortKey.width.label, "Width", "sortkey width label")
        eq(SortKey.security.label, "Security", "sortkey security label")
        eq(SortKey.util.label, "Load", "sortkey util label")
        eq(SortKey.gen.label, "Gen", "sortkey gen label")
        eq(SortKey.stations.label, "Sta", "sortkey stations label")
        eq(SortKey.risk.label, "Risk", "sortkey risk label")
    }

    // MARK: CoreWLAN value maps

    static func testValueMaps() {
        eq(widthCodeToMHz(1), 20, "width 1→20")
        eq(widthCodeToMHz(2), 40, "width 2→40")
        eq(widthCodeToMHz(3), 80, "width 3→80")
        eq(widthCodeToMHz(4), 160, "width 4→160")
        eq(widthCodeToMHz(5), 320, "width 5→320 (WiFi 7)")
        eq(widthCodeToMHz(9), 0, "width unknown→0")

        eq(phyModeCodeToLabel(1), "11a", "phy 1→11a")
        eq(phyModeCodeToLabel(2), "11b", "phy 2→11b")
        eq(phyModeCodeToLabel(3), "11g", "phy 3→11g")
        eq(phyModeCodeToLabel(4), "11n", "phy 4→11n")
        eq(phyModeCodeToLabel(5), "11ac", "phy 5→11ac")
        eq(phyModeCodeToLabel(6), "11ax", "phy 6→11ax")
        eq(phyModeCodeToLabel(7), "11be", "phy 7→11be")
        eq(phyModeCodeToLabel(0), nil, "phy 0→nil")

        eq(mcsMapStreams(0xFFFF), 0, "all 0b11 → 0 streams")
        eq(mcsMapStreams(0xFFFC), 1, "1 stream supported")
        eq(mcsMapStreams(0xFFF0), 2, "2 streams supported")
        eq(mcsMapStreams(0x0000), 8, "8 streams supported")

        eq(formatRateMbps(54.0), "54 Mbps", "whole rate omits decimal")
        eq(formatRateMbps(5.5), "5.5 Mbps", "fractional rate keeps .1f")

        eq(signalColorCode(-40), 46, "rssi -40 bright green")
        eq(signalColorCode(-50), 46, "rssi -50 boundary")
        eq(signalColorCode(-55), 82, "rssi -55 green")
        eq(signalColorCode(-65), 226, "rssi -65 yellow")
        eq(signalColorCode(-70), 208, "rssi -70 orange")
        eq(signalColorCode(-85), 196, "rssi -85 red")
    }

    // MARK: QBSS Load parsing

    static func testQBSS() {
        // Well-formed stream: an SSID IE (id 0) then QBSS Load (id 11, len 5, util 51).
        let ies = Data([0, 3, 65, 66, 67, 11, 5, 1, 0, 51, 0, 0])
        ok(abs(qbssUtilization(ies)! - 51.0 / 255.0) < 1e-12, "QBSS utilisation parsed (51/255)")
        eq(qbssUtilization(Data([0, 3, 65, 66, 67])), nil, "no QBSS IE → nil")
        eq(qbssUtilization(nil), nil, "nil IE data → nil")
        eq(qbssUtilization(Data()), nil, "empty IE data → nil")
        eq(qbssUtilization(Data([11])), nil, "lone id byte → nil")
        eq(qbssUtilization(Data([11, 9, 1, 2])), nil, "truncated body → nil")
        eq(qbssUtilization(Data([11, 2, 1, 2])), nil, "QBSS body too short (len<3) → skipped")
        // A short id-11 element is skipped, but a later well-formed one still counts.
        ok(qbssUtilization(Data([11, 2, 1, 2, 11, 5, 0, 0, 255, 0, 0])) == 1.0,
           "well-formed QBSS parsed after a short one")
    }

    // MARK: Full 802.11 Information Element parser

    static func testBeaconIEs() {
        func ie(_ id: UInt8, _ body: [UInt8]) -> [UInt8] { [id, UInt8(body.count)] + body }

        // Empty / malformed streams.
        eq(parseBeaconIEs(nil), nil, "nil → nil")
        eq(parseBeaconIEs(Data()), nil, "empty → nil")
        eq(parseBeaconIEs(Data([11])), nil, "1 byte → nil")
        eq(parseBeaconIEs(Data([11, 5, 1, 2])), nil, "truncated first IE → nil")

        // Valid IE followed by a truncated trailing IE still preserves the valid IE.
        let partial = parseBeaconIEs(Data(ie(7, [85, 83, 32]) + [11, 9, 1]))
        eq(partial?.country, "US", "valid IE kept before truncated trailer")
        eq(partial?.ieCount, 1, "only complete IEs counted")

        // Supported & Extended Supported Rates (ignore 0 and BSS membership selectors > 108).
        let rates = parseBeaconIEs(Data(ie(1, [0x00, 0x82, 0x0B, 0xFF]) + ie(50, [0x6C])))!
        eq(rates.maxLegacyRateMbps, 54.0, "max legacy rate 54 Mbps")

        // Country IE edge cases (short, non-alpha byte 0, non-alpha byte 1, valid).
        eq(parseBeaconIEs(Data(ie(7, [85])))?.country, nil, "1-byte country → nil")
        eq(parseBeaconIEs(Data(ie(7, [49, 83])))?.country, nil, "digit in byte 0 → nil")
        eq(parseBeaconIEs(Data(ie(7, [85, 49])))?.country, nil, "digit in byte 1 → nil")
        eq(parseBeaconIEs(Data(ie(7, [71, 66, 32])))?.country, "GB", "valid GB country")

        // QBSS Load: 3-byte (no admission cap) vs 5-byte (full).
        let qbss3 = parseBeaconIEs(Data(ie(11, [3, 0, 51])))!
        eq(qbss3.stationCount, 3, "3-byte QBSS stationCount")
        eq(qbss3.admissionCapacity, nil, "3-byte QBSS has no admissionCapacity")
        let qbss5 = parseBeaconIEs(Data(ie(11, [14, 0, 128, 0x10, 0x27])))!
        eq(qbss5.stationCount, 14, "5-byte QBSS stationCount")
        eq(qbss5.admissionCapacity, 10000, "5-byte QBSS admissionCapacity")

        // HT Capabilities (45) & HT Operation (61).
        eq(parseBeaconIEs(Data(ie(45, [0, 0])))?.wifiGen, 4, "short HT cap still marks Wi-Fi 4")
        eq(parseBeaconIEs(Data(ie(45, [0, 0, 0, 0, 0, 0, 0])))?.maxStreams, nil, "all-zero HT MCS → nil streams")
        eq(parseBeaconIEs(Data(ie(45, [0, 0, 0, 0xFF, 0xFF, 0, 0])))?.maxStreams, 2, "HT cap 2 streams")
        eq(parseBeaconIEs(Data(ie(61, [6])))?.secondaryOffset, nil, "short HT op → nil offset")
        eq(parseBeaconIEs(Data(ie(61, [6, 0])))?.secondaryOffset, 0, "HT op 0 → none")
        eq(parseBeaconIEs(Data(ie(61, [6, 1])))?.secondaryOffset, 1, "HT op 1 → above")
        eq(parseBeaconIEs(Data(ie(61, [6, 2])))?.secondaryOffset, nil, "HT op 2 (reserved) → ignored")
        eq(parseBeaconIEs(Data(ie(61, [6, 3])))?.secondaryOffset, -1, "HT op 3 → below")

        // RSN (48): error/truncation paths + ciphers, AKMs, vendor suite, unknown IEEE suite, PMF modes.
        eq(parseBeaconIEs(Data(ie(48, [1, 0, 0])))?.pmf, nil, "RSN len<8 ignored")
        eq(parseBeaconIEs(Data(ie(48, [2, 0, 0, 15, 172, 4, 0, 0])))?.ciphers, [], "RSN version != 1 ignored")
        eq(parseBeaconIEs(Data(ie(48, [1, 0, 0, 15, 172, 4, 5, 0])))?.akms, [], "RSN truncated pairwise list")
        eq(parseBeaconIEs(Data(ie(48, [1, 0, 0, 15, 172, 4, 0, 0])))?.akms, [], "RSN ends after pairwise count")
        eq(parseBeaconIEs(Data(ie(48, [1, 0, 0, 15, 172, 4, 0, 0, 3, 0])))?.pmf, nil, "RSN truncated AKM list")
        eq(parseBeaconIEs(Data(ie(48, [1, 0, 0, 15, 172, 4, 0, 0, 0, 0])))?.pmf, nil, "RSN ends before caps")
        func rsnCaps(_ capsLo: UInt8) -> BeaconInfo {
            let body: [UInt8] = [
                1, 0,                     // version 1
                0x00, 0x0F, 0xAC, 4,      // group: CCMP-128
                3, 0,                     // 3 pairwise ciphers (incl. dup, unknown IEEE, vendor OUI)
                0x00, 0x0F, 0xAC, 4,      // CCMP-128 (dup)
                0x00, 0x0F, 0xAC, 99,     // unknown IEEE suite
                0x00, 0x50, 0xF2, 2,      // vendor OUI suite
                2, 0,                     // 2 AKMs
                0x00, 0x0F, 0xAC, 8,      // SAE
                0x00, 0x0F, 0xAC, 2,      // PSK
                capsLo, 0x00,             // RSN capabilities
            ]
            return parseBeaconIEs(Data(ie(48, body)))!
        }
        let rsnReq = rsnCaps(0xC0)
        eq(rsnReq.ciphers, ["CCMP-128", "00:0f:ac:99", "00:50:f2:2"], "RSN ciphers deduped & decoded")
        eq(rsnReq.akms, ["SAE", "PSK"], "RSN AKMs decoded")
        eq(rsnReq.pmf, "required", "MFPR=1 → PMF required")
        eq(rsnCaps(0x80).pmf, "capable", "MFPC=1, MFPR=0 → PMF capable")
        eq(rsnCaps(0x00).pmf, "disabled", "MFPC=0, MFPR=0 → PMF disabled")

        // Roaming amendments (54 = 11r, 70 = 11k, 127 = 11v).
        eq(parseBeaconIEs(Data(ie(127, [0, 0])))?.amendments, [], "short ext cap → no 11v")
        eq(parseBeaconIEs(Data(ie(127, [0, 0, 0])))?.amendments, [], "bit 19 clear → no 11v")
        let roam = parseBeaconIEs(Data(ie(54, [0, 0, 0]) + ie(70, [0]) + ie(127, [0, 0, 0x08])))!
        eq(roam.amendments, ["11r", "11k", "11v"], "11r + 11k + 11v parsed")

        // Cisco CCX AP Name (133).
        let pad10 = Array(repeating: UInt8(0), count: 10)
        eq(parseBeaconIEs(Data(ie(133, [0, 0])))?.apName, nil, "short IE 133 → nil")
        eq(parseBeaconIEs(Data(ie(133, pad10 + [0x01] + Array(repeating: 0, count: 15))))?.apName, nil,
           "non-printable AP name → nil")
        eq(parseBeaconIEs(Data(ie(133, pad10 + [0x20, 0x20, 0] + Array(repeating: 0, count: 13))))?.apName, nil,
           "whitespace-only AP name → nil")
        eq(parseBeaconIEs(Data(ie(133, pad10 + Array("AP-Floor2".utf8) + Array(repeating: 0, count: 7))))?.apName,
           "AP-Floor2", "null-terminated Cisco AP name")
        eq(parseBeaconIEs(Data(ie(133, pad10 + Array("0123456789ABCDEF".utf8))))?.apName,
           "0123456789ABCDEF", "full 16-char Cisco AP name")

        // VHT Cap (191) & VHT Op (192).
        eq(parseBeaconIEs(Data(ie(191, [0, 0])))?.wifiGen, 5, "short VHT cap → Wi-Fi 5")
        eq(parseBeaconIEs(Data(ie(191, [0, 0, 0, 0, 0xFF, 0xFF])))?.maxStreams, nil, "empty VHT MCS → nil")
        eq(parseBeaconIEs(Data(ie(191, [0, 0, 0, 0, 0x00, 0xFF])))?.maxStreams, 4, "VHT cap 4 streams")
        eq(parseBeaconIEs(Data(ie(192, [1, 42, 0])))?.wifiGen, 5, "VHT op → Wi-Fi 5")

        // Vendor Specific (221): short, 3-byte WFA, WPA1, WMM, WPS, unknown WFA subtype, known Apple, unknown OUI.
        let vend = parseBeaconIEs(Data(
            ie(221, [0, 1]) +
            ie(221, [0x00, 0x50, 0xF2]) +
            ie(221, [0x00, 0x50, 0xF2, 0x01]) +
            ie(221, [0x00, 0x50, 0xF2, 0x02]) +
            ie(221, [0x00, 0x50, 0xF2, 0x04]) +
            ie(221, [0x00, 0x50, 0xF2, 0x09]) +
            ie(221, [0x00, 0x17, 0xF2, 0x00]) +
            ie(221, [0xAA, 0xBB, 0xCC, 0x00])
        ))!
        eq(vend.wpa1, true, "WPA1 vendor IE detected")
        eq(vend.wps, WPSInfo(), "empty WPS payload yields default WPSInfo")
        eq(vend.amendments, ["WMM", "WPS"], "WMM and WPS extracted from 00:50:f2 vendor IEs")
        eq(vend.vendors, ["Microsoft/WFA", "Apple", "aa:bb:cc"], "vendors mapped & deduped")
        eq(vend.ieIDs, ["221"], "duplicate IE IDs deduped")

        // WPS TLV decoding (IE 221 00:50:F2:04): full attributes, edge lengths, whitespace strings, unknown & truncated TLVs.
        func tlv(_ attr: UInt16, _ body: [UInt8]) -> [UInt8] {
            [UInt8(attr >> 8), UInt8(attr & 0xFF), UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body
        }
        let wpsFullBody: [UInt8] = [0x00, 0x50, 0xF2, 0x04]
            + tlv(0x104A, [0x10])                       // Version (unknown → default: break)
            + tlv(0x1044, [0x02])                       // State: configured
            + tlv(0x1057, [0x00])                       // AP Setup Locked: unlocked
            + tlv(0x1008, [0x01, 0x8C])                 // Config methods: PIN + PBC
            + tlv(0x1021, Array("Netgear".utf8))        // Manufacturer
            + tlv(0x1023, Array("R7000".utf8))          // Model Name
            + tlv(0x1024, Array("v2".utf8))             // Model Number
            + tlv(0x1011, Array("LivingRoom".utf8))     // Device Name
            + [0x10, 0x21, 0x00, 0x05, 0x41]            // Truncated trailing TLV → breaks safely
        let wpsFull = parseBeaconIEs(Data(ie(221, wpsFullBody)))!.wps!
        eq(wpsFull.configured, true, "WPS state 2 → configured")
        eq(wpsFull.locked, false, "WPS lock 0 → unlocked")
        ok(wpsFull.pinEnabled && wpsFull.pbcEnabled, "WPS PIN & PBC decoded")
        eq(wpsFull.manufacturer, "Netgear", "WPS manufacturer")
        eq(wpsFull.modelName, "R7000", "WPS modelName")
        eq(wpsFull.modelNumber, "v2", "WPS modelNumber")
        eq(wpsFull.deviceName, "LivingRoom", "WPS deviceName")

        let wpsEdgeBody: [UInt8] = [0x00, 0x50, 0xF2, 0x04]
            + tlv(0x1044, [])                           // 0-len state → ignored
            + tlv(0x1044, [0x01])                       // State 1 → unconfigured
            + tlv(0x1057, [])                           // 0-len locked → ignored
            + tlv(0x1057, [0x01])                       // Locked 1 → locked
            + tlv(0x1008, [0x00])                       // 1-len config methods → ignored
            + tlv(0x1008, [0x00, 0x00])                 // Neither PIN nor PBC
            + tlv(0x1021, [])                           // 0-len string → nil
            + tlv(0x1023, Array("   ".utf8))            // Whitespace string → nil
            + tlv(0x1024, [])                           // 0-len modelNumber → nil
            + tlv(0x1011, [])                           // 0-len deviceName → nil
        let wpsEdge = parseBeaconIEs(Data(ie(221, wpsEdgeBody)))!.wps!
        eq(wpsEdge.configured, false, "WPS state 1 → unconfigured")
        eq(wpsEdge.locked, true, "WPS lock 1 → locked")
        ok(!wpsEdge.pinEnabled && !wpsEdge.pbcEnabled, "WPS 0x0000 → no PIN/PBC")
        ok(wpsEdge.manufacturer == nil && wpsEdge.modelName == nil
           && wpsEdge.modelNumber == nil && wpsEdge.deviceName == nil, "empty/blank WPS strings → nil")

        // Extension IEs (255): empty ext, HE Cap (35), HE Op (36), EHT Op/MLO/Cap (106/107/108), unknown ext.
        eq(parseBeaconIEs(Data(ie(255, [])))?.ieIDs, ["255"], "0-length IE 255 handled cleanly")
        eq(parseBeaconIEs(Data(ie(255, [35, 0])))?.wifiGen, 6, "short HE cap → Wi-Fi 6")
        eq(parseBeaconIEs(Data(ie(255, [35] + Array(repeating: 0, count: 17) + [0xFF, 0xFF])))?.maxStreams, nil,
           "empty HE MCS → nil")
        let heFull = parseBeaconIEs(Data(
            ie(255, [35] + Array(repeating: 0, count: 17) + [0xF0, 0xFF]) +
            ie(255, [36, 0]) +
            ie(255, [36, 0, 0, 0, 0x85]) +
            ie(255, [36, 0, 0, 0, 0x00]) +
            ie(255, [36, 0, 0, 0, 0x2A]) +
            ie(255, [99, 0])
        ))!
        eq(heFull.wifiGen, 6, "HE → Wi-Fi 6")
        eq(heFull.maxStreams, 2, "HE cap 2 streams")
        eq(heFull.bssColor, 42, "HE op BSS color 42 (disabled/0 ignored)")
        eq(heFull.ieIDs, ["255:35", "255:36", "255:99"], "extension IE tags formatted as 255:<ext>")

        let eht = parseBeaconIEs(Data(ie(255, [106, 0]) + ie(255, [107, 0]) + ie(255, [108, 0])))!
        eq(eht.wifiGen, 7, "EHT → Wi-Fi 7")
        eq(eht.amendments, ["MLO"], "Multi-Link IE → MLO amendment")
    }

    // MARK: Passive Risk & Anomaly Engine (Whitehat / Security mode)

    static func testRisks() {
        let was = Ansi.enabled
        defer { Ansi.enabled = was }
        Ansi.enabled = false

        // RiskSeverity ordering, labels & colors.
        let sevs: [RiskSeverity] = [.info, .low, .medium, .high, .critical]
        ok(RiskSeverity.info < .low && .low < .medium && .medium < .high && .high < .critical, "severity ordering")
        eq(sevs.map(\.label), ["INFO", "LOW", "MED", "HIGH", "CRIT"], "severity labels")
        eq(sevs.map(\.colorCode), [244, 75, 226, 208, 196], "severity color codes")

        // RiskReport.hasEvilTwin across EVIL-TWIN-*, SSID-LOOKALIKE, other, and empty.
        let fET = RiskFinding(severity: .critical, code: "EVIL-TWIN-SEC", title: "t", detail: "d")
        let fLA = RiskFinding(severity: .high, code: "SSID-LOOKALIKE", title: "t", detail: "d")
        let fOther = RiskFinding(severity: .medium, code: "NO-PMF", title: "t", detail: "d")
        ok(RiskReport(score: 50, level: "CRIT", grade: "D", maxSeverity: .critical, findings: [fET]).hasEvilTwin,
           "EVIL-TWIN-* triggers hasEvilTwin")
        ok(RiskReport(score: 30, level: "HIGH", grade: "C", maxSeverity: .high, findings: [fOther, fLA]).hasEvilTwin,
           "SSID-LOOKALIKE triggers hasEvilTwin")
        ok(!RiskReport(score: 18, level: "MED", grade: "C", maxSeverity: .medium, findings: [fOther]).hasEvilTwin,
           "unrelated finding → !hasEvilTwin")
        ok(!RiskReport(score: 0, level: "OK", grade: "A", maxSeverity: nil, findings: []).hasEvilTwin,
           "empty findings → !hasEvilTwin")

        // Helpers: isDefaultSSID, hasMixedScriptHomoglyph, riskLevelColor, wpsShortLabel, pmfShortLabel.
        ok(isDefaultSSID("NETGEAR-5G"), "NETGEAR matches default SSID")
        ok(!isDefaultSSID("CustomOffice"), "custom name is not default SSID")
        ok(hasMixedScriptHomoglyph("Cafe\u{0430}"), "Latin + Cyrillic → homoglyph")
        ok(hasMixedScriptHomoglyph("A\u{03B1}"), "Upper Latin + Greek → homoglyph")
        ok(!hasMixedScriptHomoglyph("Office5G"), "pure Latin → not homoglyph")
        ok(!hasMixedScriptHomoglyph("\u{041A}\u{0430}\u{0444}\u{0435}"), "pure Cyrillic → not homoglyph")
        ok(!hasMixedScriptHomoglyph("12345"), "digits only → not homoglyph")

        eq(riskLevelColor("CRIT"), 196, "CRIT color")
        eq(riskLevelColor("HIGH"), 208, "HIGH color")
        eq(riskLevelColor("MED"), 226, "MED color")
        eq(riskLevelColor("LOW"), 75, "LOW color")
        eq(riskLevelColor("OK"), 46, "OK color")

        eq(wpsShortLabel(nil), "—", "nil WPS → dash")
        eq(wpsShortLabel(WPSInfo(locked: true, pinEnabled: true)), "lock", "locked WPS → lock")
        eq(wpsShortLabel(WPSInfo(locked: false, pinEnabled: true)), "PIN!", "unlocked PIN WPS → PIN!")
        eq(wpsShortLabel(WPSInfo(locked: false, pinEnabled: false)), "on", "unlocked PBC WPS → on")

        eq(pmfShortLabel("required"), "req", "PMF required")
        eq(pmfShortLabel("capable"), "cap", "PMF capable")
        eq(pmfShortLabel("disabled"), "off", "PMF disabled")
        eq(pmfShortLabel(nil), "—", "PMF nil")

        func codes(_ r: RiskReport) -> Set<String> { Set(r.findings.map(\.code)) }

        // Clean WPA3 network → OK / Grade A / score 0.
        var clean = mk("HardenedCorp", -50, 36, .ghz5, 80, sec: "WPA3")
        clean.beaconInterval = 100
        clean.beacon = BeaconInfo(country: "US", pmf: "required", ciphers: ["CCMP-128"], akms: ["SAE"], ieCount: 12)
        let rClean = assessNetwork(clean)
        eq(rClean.score, 0, "hardened WPA3 → score 0")
        eq(rClean.level, "OK", "hardened WPA3 → OK")
        eq(rClean.grade, "A", "hardened WPA3 → Grade A")
        eq(rClean.findings, [], "hardened WPA3 → no findings")

        // 1. Crypto weaknesses: Open, WEP (all 4 triggers), WPA1 (all 3 triggers), TKIP, WPA2-PSK, WPA3-DOWNGRADE, EAP-SHA1.
        let rOpen = assessNetwork(mk("FreeWifi", -50, 1, .ghz24, sec: "Open"))
        ok(codes(rOpen).contains("OPEN") && rOpen.level == "CRIT" && rOpen.grade == "D", "Open → CRIT (55, D)")

        ok(codes(assessNetwork(mk("w1", -50, 1, .ghz24, sec: "WEP"))).contains("WEP"), "WEP via security")
        ok(codes(assessNetwork(mk("w2", -50, 1, .ghz24, sec: "dWEP"))).contains("WEP"), "WEP via dWEP")
        var wep40 = mk("w3", -50, 1, .ghz24, sec: "WPA3"); wep40.beacon = BeaconInfo(ciphers: ["WEP-40"])
        ok(codes(assessNetwork(wep40)).contains("WEP"), "WEP via WEP-40 cipher")
        var wep104 = mk("w4", -50, 1, .ghz24, sec: "WPA3"); wep104.beacon = BeaconInfo(ciphers: ["WEP-104"])
        ok(codes(assessNetwork(wep104)).contains("WEP"), "WEP via WEP-104 cipher")

        ok(codes(assessNetwork(mk("p1", -50, 1, .ghz24, sec: "WPA"))).contains("WPA1"), "WPA1 via WPA")
        ok(codes(assessNetwork(mk("p2", -50, 1, .ghz24, sec: "WPA-E"))).contains("WPA1"), "WPA1 via WPA-E")
        var wpa1Tkip = mk("p3", -50, 1, .ghz24, sec: "WPA3")
        wpa1Tkip.beacon = BeaconInfo(ciphers: ["TKIP"], wpa1: true)
        let rWT = assessNetwork(wpa1Tkip)
        ok(codes(rWT).contains("WPA1") && codes(rWT).contains("TKIP"), "WPA1 via vendor IE + TKIP cipher")
        eq(rWT.level, "CRIT", "score 65 (>=60) without critical finding → CRIT")
        eq(rWT.grade, "F", "score 65 → Grade F")

        let rWpa2 = assessNetwork(mk("Home", -50, 6, .ghz24, sec: "WPA2"))
        ok(codes(rWpa2).contains("WPA2-PSK") && rWpa2.level == "MED" && rWpa2.grade == "C", "WPA2-PSK → MED (15, C)")

        let rTrans = assessNetwork(mk("Trans", -50, 36, .ghz5, sec: "WPA2/3"))
        ok(codes(rTrans).contains("WPA3-DOWNGRADE") && rTrans.level == "LOW" && rTrans.grade == "B",
           "WPA2/3 → LOW (8, B)")

        // EAP-SHA1: triggers when 802.1X lacks SHA256 & SuiteB-192; suppressed when either is present.
        var eap1 = mk("Corp", -50, 36, .ghz5, sec: "WPA2-E"); eap1.beacon = BeaconInfo(akms: ["802.1X"])
        ok(codes(assessNetwork(eap1)).contains("EAP-SHA1"), "802.1X alone → EAP-SHA1")
        var eap2 = mk("Corp", -50, 36, .ghz5, sec: "WPA2-E"); eap2.beacon = BeaconInfo(akms: ["802.1X", "802.1X-SHA256"])
        ok(!codes(assessNetwork(eap2)).contains("EAP-SHA1"), "802.1X-SHA256 suppresses EAP-SHA1")
        var eap3 = mk("Corp", -50, 36, .ghz5, sec: "WPA3-E"); eap3.beacon = BeaconInfo(akms: ["802.1X", "SuiteB-192"])
        ok(!codes(assessNetwork(eap3)).contains("EAP-SHA1"), "SuiteB-192 suppresses EAP-SHA1")

        // 2. Management frames & attack surface: NO-PMF, WPS-PIN, WPS-ACTIVE, WPS-LOCKED, WPS-LEAK, IBSS.
        var noPmf = mk("Home", -50, 6, .ghz24, sec: "WPA2")
        noPmf.beacon = BeaconInfo(pmf: "disabled", wps: WPSInfo(locked: false, pinEnabled: false))
        let rNoPmf = assessNetwork(noPmf)
        ok(codes(rNoPmf).contains("NO-PMF") && codes(rNoPmf).contains("WPS-ACTIVE"), "NO-PMF + WPS-ACTIVE")
        eq(rNoPmf.level, "HIGH", "score 48 (>=35) without high finding → HIGH")

        var wpsPin = mk("PinAP", -50, 6, .ghz24, sec: "WPA3")
        wpsPin.beacon = BeaconInfo(wps: WPSInfo(locked: false, pinEnabled: true, manufacturer: "TP-Link", modelName: "Archer"))
        let rPin = assessNetwork(wpsPin)
        ok(codes(rPin).contains("WPS-PIN") && codes(rPin).contains("WPS-LEAK"), "WPS-PIN + WPS-LEAK")

        var wpsLocked = mk("LockAP", -50, 6, .ghz24, sec: "WPA3")
        wpsLocked.beacon = BeaconInfo(wps: WPSInfo(locked: true, pinEnabled: true))
        let rLocked = assessNetwork(wpsLocked)
        ok(codes(rLocked).contains("WPS-LOCKED") && !codes(rLocked).contains("WPS-LEAK"), "locked WPS with PIN → WPS-LOCKED")

        var ibss = mk("AdHoc", -50, 6, .ghz24, sec: "WPA3"); ibss.ibss = true
        let rIbss = assessNetwork(ibss)
        ok(codes(rIbss).contains("IBSS") && rIbss.level == "HIGH" && rIbss.grade == "C", "IBSS → HIGH (25, C)")

        // 3. Evil Twin, spoofing & beacon anomalies.
        let ctrl = assessNetwork(mk("Bad\u{1B}AP", -50, 1, .ghz24, sec: "WPA3"))
        ok(codes(ctrl).contains("SSID-CONTROL"), "control chars → SSID-CONTROL")
        let homo = assessNetwork(mk("Corp\u{0430}", -50, 1, .ghz24, sec: "WPA3"))
        ok(codes(homo).contains("SSID-HOMOGLYPH"), "mixed script → SSID-HOMOGLYPH")

        var etA = mk("OfficeWiFi", -45, 36, .ghz5, sec: "WPA3")
        etA.beacon = BeaconInfo(country: "US", pmf: "required", ieCount: 10)
        var etB = mk("OfficeWiFi", -48, 6, .ghz24, sec: "Open")
        etB.beacon = BeaconInfo(country: "US", pmf: "disabled", ieCount: 10)
        var etC = mk("OfficeWiFi", -55, 40, .ghz5, sec: "WPA3")
        etC.beacon = BeaconInfo(country: "DE", pmf: "required", ieCount: 10)
        let etD = mk("OfficeWiFi", -60, 44, .ghz5, sec: "WPA3")        // nil beacon / nil country
        let etHidden = mk("‹hidden›", -65, 1, .ghz24, sec: "Open", hidden: true)
        let etLook = mk(" officewifi ", -52, 11, .ghz24, sec: "WPA3")
        let etBlank = mk("   ", -70, 1, .ghz24, sec: "WPA3")
        let peerGroup = [etA, etB, etC, etD, etHidden, etLook, etBlank]

        let rEtA = assessNetwork(etA, peers: peerGroup)
        ok(codes(rEtA).contains("EVIL-TWIN-SEC") && codes(rEtA).contains("EVIL-TWIN-PROFILE")
           && codes(rEtA).contains("SSID-LOOKALIKE"), "Evil Twin security + PMF/country + lookalike detected")
        // Country-only profile mismatch (same security, same PMF, different country).
        let rCountryDiff = assessNetwork(etA, peers: [etA, etC, etD])
        ok(codes(rCountryDiff).contains("EVIL-TWIN-PROFILE") && !codes(rCountryDiff).contains("EVIL-TWIN-SEC"),
           "country mismatch triggers EVIL-TWIN-PROFILE")
        // Blank non-hidden SSID hits !norm.isEmpty false branch without crashing.
        ok(!codes(assessNetwork(etBlank, peers: peerGroup)).contains("SSID-LOOKALIKE"), "blank SSID skips lookalike")
        // Peer with nil PMF/country vs self with nil PMF/country hits nil guards.
        ok(!codes(assessNetwork(etD, peers: [etA, etD])).contains("EVIL-TWIN-PROFILE"), "nil beacon/country skips profile diff")

        var oddBI = mk("Rogue1", -50, 1, .ghz24, sec: "WPA3"); oddBI.beaconInterval = 50
        ok(codes(assessNetwork(oddBI)).contains("ANOMALOUS-BEACON"), "non-100ms beacon interval → ANOMALOUS-BEACON")
        var sparse = mk("Rogue2", -50, 1, .ghz24, sec: "WPA3"); sparse.beacon = BeaconInfo(ieCount: 2)
        ok(codes(assessNetwork(sparse)).contains("ANOMALOUS-BEACON"), "ieCount <= 3 → ANOMALOUS-BEACON")
        var zeroIE = mk("ZeroIE", -50, 1, .ghz24, sec: "WPA3"); zeroIE.beacon = BeaconInfo(ieCount: 0)
        ok(!codes(assessNetwork(zeroIE)).contains("ANOMALOUS-BEACON"), "ieCount == 0 does not trigger sparse IE")

        // 4. Recon & info leaks: AP-NAME-LEAK, HIDDEN, DEFAULT-SSID.
        var apLeak = mk("NETGEAR-24", -50, 1, .ghz24, sec: "WPA3")
        apLeak.beacon = BeaconInfo(apName: "Lobby-AP1")
        let rLeak = assessNetwork(apLeak)
        ok(codes(rLeak).contains("AP-NAME-LEAK") && codes(rLeak).contains("DEFAULT-SSID"), "AP-NAME-LEAK + DEFAULT-SSID")
        let rHid = assessNetwork(mk("‹hidden›", -60, 1, .ghz24, sec: "WPA3", hidden: true))
        ok(codes(rHid).contains("HIDDEN") && !codes(rHid).contains("DEFAULT-SSID"), "HIDDEN finding on cloaked AP")

        // enrichRisks + formatSecuritySummary (all 5 levels, un-enriched fallback, with & without Evil Twin).
        let mixedRaw = [
            mk("OpenAP", -45, 1, .ghz24, sec: "Open"),           // CRIT
            ibss,                                                 // HIGH
            mk("HomeWPA2", -55, 6, .ghz24, sec: "WPA2"),         // MED
            mk("TransAP", -60, 36, .ghz5, sec: "WPA2/3"),        // LOW
            clean,                                                // OK
        ]
        let sumClean = formatSecuritySummary(mixedRaw)
        ok(sumClean[0].contains("CRIT 1") && sumClean[0].contains("HIGH 1") && sumClean[0].contains("MED 1")
           && sumClean[0].contains("LOW 1") && sumClean[0].contains("OK 1"), "summary counts all 5 risk tiers")
        ok(sumClean[1].contains("no Evil Twin"), "summary reports no Evil Twin when absent")

        let enrichedET = enrichRisks([etA, etB])
        let sumET = formatSecuritySummary(enrichedET)
        ok(sumET[1].contains("EVIL TWIN") && sumET[1].contains("OfficeWiFi"), "summary highlights Evil Twin SSID")

        // formatAuditReport: 0 findings (singular & plural) + risky networks (connected & non-connected).
        let auditOne = formatAuditReport([clean]).joined(separator: "\n")
        ok(auditOne.contains("No security findings across 1 network."), "singular no-findings message")
        let auditTwo = formatAuditReport([clean, clean]).joined(separator: "\n")
        ok(auditTwo.contains("No security findings across 2 networks."), "plural no-findings message")
        let auditRisky = formatAuditReport(
            [mk("MyOpen", -45, 1, .ghz24, sec: "Open"), mk("OtherOpen", -55, 6, .ghz24, sec: "Open"), etHidden],
            connSSID: "MyOpen"
        ).joined(separator: "\n")
        ok(auditRisky.contains("▸ MyOpen") && auditRisky.contains("OtherOpen")
           && auditRisky.contains("OPEN") && auditRisky.contains("HIDDEN"),
           "audit report renders connected mark and prioritized findings")
        let auditNoConn = formatAuditReport([mk("OtherOpen", -55, 6, .ghz24, sec: "Open")]).joined(separator: "\n")
        ok(!auditNoConn.contains("▸ ") && auditNoConn.contains("OtherOpen"), "audit report without connSSID omits marker")
        // Pre-enriched networks keep their cross-band Evil Twin findings even after band filtering.
        let filtered5G = enrichedET.filter { $0.band == .ghz5 }
        let auditPreEnriched = formatAuditReport(filtered5G).joined(separator: "\n")
        ok(auditPreEnriched.contains("EVIL-TWIN-SEC"), "pre-enriched cross-band Evil Twin preserved after band filter")
    }

    // MARK: Survey aggregation

    static func testSurvey() {
        // SurveyNet round-trips a BSS through Codable and back.
        let src = mk("Home", -48, 36, .ghz5, 80, util: 0.3)
        let scan = SurveyScan(ts: 3600 * 5 + 60, nets: [SurveyNet(src)])
        let data = try! JSONEncoder().encode(scan)
        let back = try! JSONDecoder().decode(SurveyScan.self, from: data)
        eq(back.nets.count, 1, "survey scan round-trips through JSON")
        let b = back.nets[0].bss
        ok(b.ssid == "Home" && b.rssi == -48 && b.channel == 36 && b.band == .ghz5
           && b.widthMHz == 80 && b.utilization == 0.3, "SurveyNet ↔ BSS keeps scoring fields")
        ok(b.noise == 0 && !b.hidden, "unlogged fields get inert defaults")

        // conn: the connected SSID as of that scan, so --report can exclude your own
        // network (it runs no scan helper, and macOS denies the front-end the name).
        // Optional, so lines written before the field existed still decode.
        eq(SurveyScan(ts: 1, nets: []).conn, nil, "conn defaults to nil")
        let withConn = try! JSONEncoder().encode(SurveyScan(ts: 1, nets: [], conn: "Home"))
        eq(try! JSONDecoder().decode(SurveyScan.self, from: withConn).conn, "Home", "conn round-trips")
        eq(try! JSONDecoder().decode(SurveyScan.self, from: Data(#"{"ts":1,"nets":[]}"#.utf8)).conn, nil,
           "a log line without conn still decodes")

        // plausible: a hand-edited or corrupted log line can decode as valid JSON and
        // still be nonsense. rssi is the one that does damage — 10^(rssi/10) overflows
        // to +inf, poisoning every average and trapping the dB conversion that prints
        // it — so an impossible (positive) RSSI means the whole line is junk.
        ok(mk("A", 100000, 36, .ghz5).linearPower.isInfinite, "absurd rssi overflows linearPower to +inf")
        ok(SurveyScan(ts: 0, nets: [SurveyNet(mk("A", -48, 36, .ghz5))]).plausible, "a real RSSI is plausible")
        ok(SurveyScan(ts: 0, nets: [SurveyNet(mk("A", 0, 36, .ghz5))]).plausible, "0 dBm is the upper bound")
        ok(SurveyScan(ts: 0, nets: []).plausible, "an empty scan is plausible")
        ok(!SurveyScan(ts: 0, nets: [SurveyNet(mk("A", 100000, 36, .ghz5))]).plausible,
           "impossible positive RSSI → implausible line")
        ok(!SurveyScan(ts: 0, nets: [SurveyNet(mk("ok", -50, 36, .ghz5)), SurveyNet(mk("bad", 1, 36, .ghz5))]).plausible,
           "one junk row condemns the line")
        // Width and utilization can be corrupt too. A huge 6 GHz width makes the bonding
        // table build one slot per 20 MHz of it (2^40 MHz → billions: a stall or a crash),
        // and a huge utilization scales energy to +inf (the same dB trap as RSSI).
        func one(w: Int = 20, util: Double? = nil) -> SurveyScan {
            SurveyScan(ts: 0, nets: [SurveyNet(mk("A", -50, 37, .ghz6, w, util: util))])
        }
        ok(one(w: 0).plausible, "width 0 (unknown) is plausible")
        ok(one(w: 320).plausible, "320 MHz (Wi-Fi 7) is plausible")
        ok(!one(w: 1 << 40).plausible, "absurd width → implausible line")
        ok(!one(w: 640).plausible, "wider than any Wi-Fi channel → implausible")
        ok(!one(w: -20).plausible, "negative width → implausible")
        ok(one(util: nil).plausible, "no utilization is plausible")
        ok(one(util: 0).plausible && one(util: 1).plausible, "utilization 0 and 1 are the bounds")
        ok(!one(util: 1e308).plausible, "absurd utilization → implausible line")
        ok(!one(util: -0.5).plausible, "negative utilization → implausible")
        ok(!one(util: .nan).plausible, "NaN utilization → implausible")
        // ts drives the header's time range and the hour buckets.
        ok(SurveyScan(ts: 1_791_965_100, nets: []).plausible, "a 2026 timestamp is plausible")
        ok(SurveyScan(ts: 4_102_444_800, nets: []).plausible, "2100-01-01 is the upper bound")
        ok(!SurveyScan(ts: 1e300, nets: []).plausible, "absurd timestamp → implausible line")
        ok(!SurveyScan(ts: -1, nets: []).plausible, "pre-1970 timestamp → implausible line")
        ok(!SurveyScan(ts: .nan, nets: []).plausible, "NaN timestamp → implausible line")

        // averageLoads: mean energy per scan (busy scan + empty scan → half), peak counts.
        let ap = mk("x", -50, 36, .ghz5)
        let avg = Survey.averageLoads([[ap], []], band: .ghz5, candidates: [36])
        ok(abs(avg[0].weighted - ap.linearPower / 2) < 1e-15, "averageLoads averages per scan")
        eq(avg[0].apCount, 1, "averageLoads keeps the peak AP count")
        eq(avg[0].strongest, -50, "averageLoads keeps the peak RSSI")
        eq(Survey.averageLoads([], band: .ghz5, candidates: [36])[0].weighted, 0, "no scans → zero loads")
        ok(Survey.averageLoads([[ap]], band: .ghz5, candidates: [36], excluding: ["x"])[0].weighted == 0,
           "averageLoads honours exclusions")

        // byHour groups by the injected hour function.
        let scans = [SurveyScan(ts: 0, nets: [SurveyNet(src)]),
                     SurveyScan(ts: 3600, nets: []), SurveyScan(ts: 30, nets: [])]
        let grouped = Survey.byHour(scans) { Int($0 / 3600) % 24 }
        eq(grouped[0]!.count, 2, "two scans grouped into hour 0")
        eq(grouped[1]!.count, 1, "one scan grouped into hour 1")
        eq(grouped[0]![0].count, 1, "logged nets materialise as BSS")

        // allDayPick: minimax — a steady channel beats one with a terrible worst hour.
        let hourA = [ChannelLoad(channel: 1, apCount: 1, weighted: 0.0, strongest: -80),
                     ChannelLoad(channel: 6, apCount: 1, weighted: 0.4, strongest: -60)]
        let hourB = [ChannelLoad(channel: 1, apCount: 1, weighted: 0.9, strongest: -40),
                     ChannelLoad(channel: 6, apCount: 1, weighted: 0.5, strongest: -60)]
        eq(Survey.allDayPick([hourA, hourB, hourA])!.channel, 6, "all-day pick minimises the worst hour")
        ok(Survey.allDayPick([]) == nil, "no data → no pick")
    }

    // MARK: Truecolor gradients / band tints

    static func testGradients() {
        // lerpRGB (tuples use built-in `==`, not generic eq)
        ok(lerpRGB(0.5, [(0.0, (0, 0, 0)), (1.0, (100, 200, 40))]) == (50, 100, 20), "lerpRGB midpoint")
        ok(lerpRGB(0.5, []) == (255, 255, 255), "lerpRGB empty stops → white")
        ok(lerpRGB(-1.0, [(0.0, (10, 20, 30)), (1.0, (90, 90, 90))]) == (10, 20, 30), "lerpRGB below first → first stop")
        ok(lerpRGB(2.0, [(0.0, (10, 20, 30)), (1.0, (90, 90, 90))]) == (90, 90, 90), "lerpRGB above last → last stop")

        ok(signalRGB(-30).g > signalRGB(-90).g, "strong signal greener than weak")
        ok(signalRGB(-90) == (220, 60, 55), "weak clamps to red stop")
        ok(signalRGB(-30) == (60, 220, 95), "strong clamps to bright-green stop")
        ok(congestionRGB(0) == (70, 200, 90), "quiet → green")
        ok(congestionRGB(1) == (220, 60, 55), "busiest → red")
        eq(congestionRGB(2).r, congestionRGB(1).r, "congestion clamps above 1")

        // band tints distinct per band, plus the unknown fallback, with a 256 fallback.
        ok(bandRGB(.ghz24) != bandRGB(.ghz5) && bandRGB(.ghz5) != bandRGB(.ghz6), "band tints distinct")
        ok(bandRGB(.unknown) == (170, 170, 170), "unknown band tint = grey")
        eq(bandColorCode(.ghz24), 222, "band 256 fallback 2.4")
        eq(bandColorCode(.ghz5), 75, "band 256 fallback 5")
        eq(bandColorCode(.ghz6), 141, "band 256 fallback 6")
        eq(bandColorCode(.unknown), 245, "band 256 fallback unknown")
    }

    // MARK: Sub-cell bars / sparklines

    static func testBars() {
        // sub-cell bars (⅛-block)
        eq(subCellBar(0, width: 10), "", "zero fraction → empty")
        eq(subCellBar(0.5, width: 0), "", "zero width → empty")
        eq(subCellBar(1.0, width: 6), "██████", "full fraction → width full blocks")
        eq(displayWidth(subCellBar(1.0, width: 6)), 6, "full bar spans exactly width cells")
        eq(subCellBar(0.5, width: 4), "██", "half of 4 → 2 full blocks")
        eq(subCellBar(0.01, width: 10), "▏", "tiny positive → 1/8 sliver")
        eq(subCellBar(0.3125, width: 4), "█▎", "1.25 cells → one full + 2/8 partial")
        ok(displayWidth(subCellBar(0.77, width: 10)) <= 10, "partial bar never exceeds width")

        // sparklines
        eq(sparkline([]), "", "empty samples → empty")
        eq(sparkline([-50], lo: -30, hi: -90), "", "degenerate scale (hi<=lo) → empty")
        eq(sparkline([-90]), "▁", "floor sample → lowest glyph")
        eq(sparkline([-30]), "█", "ceiling sample → highest glyph")
        eq(displayWidth(sparkline([-40, -55, -70, -85])), 4, "one cell per sample")
        ok(sparkline([-30]).first! != sparkline([-90]).first!, "strong vs weak differ")

        // netKey identity
        eq(netKey(mk("Home", -50, 36, .ghz5)), "Home|36|2", "netKey = ssid|chan|band")
        ok(netKey(mk("Home", -50, 36, .ghz5)) != netKey(mk("Home", -50, 36, .ghz24)),
           "same name, different band → different key")
    }

    // MARK: Display-width-aware text layout

    static func testLayout() {
        // charDisplayWidth: zero-width classes, normal, and wide.
        eq(charDisplayWidth("\u{0}"), 0, "null scalar → 0 width")
        eq(charDisplayWidth("\u{0301}"), 0, "combining acute → 0 width")     // 0x0300…0x036F
        eq(charDisplayWidth("\u{200B}"), 0, "zero-width space → 0 width")     // 0x200B…0x200F
        eq(charDisplayWidth("\u{FEFF}"), 0, "BOM / zero-width no-break → 0")
        eq(charDisplayWidth("A"), 1, "ascii → 1 width")
        eq(charDisplayWidth("é"), 1, "Latin-1 (below the U+0300 fast-path bound) → 1 width")
        eq(charDisplayWidth("Ж"), 1, "Cyrillic (above the bound, not a mark, not wide) → 1 width")
        eq(charDisplayWidth("你"), 2, "CJK → 2 width")
        eq(charDisplayWidth("😀"), 2, "emoji → 2 width")
        eq(charDisplayWidth("🇬🇧"), 2, "flag (regional indicators) → 2 width")
        eq(charDisplayWidth("\u{20D7}"), 0, "combining arrow (Mn beyond Latin block) → 0")
        eq(charDisplayWidth("\u{05B0}"), 0, "Hebrew point (Mn) → 0")
        eq(charDisplayWidth("\u{20DD}"), 0, "enclosing circle (Me) → 0")
        eq(charDisplayWidth("\u{FE0F}"), 0, "variation selector → 0")
        // Emoji glyphs the terminal paints 2 cells wide but the old table measured as 1,
        // so an SSID like "☕ Cafe" pushed every column to its right one cell over.
        eq(charDisplayWidth("\u{2615}"), 2, "☕ U+2615 (default emoji presentation) → 2")
        eq(charDisplayWidth("\u{26A1}"), 2, "⚡ U+26A1 (default emoji presentation) → 2")
        eq(charDisplayWidth("\u{2764}"), 1, "bare U+2764 (text presentation) → 1")
        eq(charDisplayWidth("\u{2764}\u{FE0F}"), 2, "U+2764 + VS16 → 2")
        eq(charDisplayWidth("\u{2764}\u{FE0E}"), 1, "U+2764 + VS15 (text) → 1")
        eq(charDisplayWidth("1\u{FE0F}\u{20E3}"), 2, "keycap on an ASCII base → 2")
        eq(charDisplayWidth("e\u{0301}"), 1, "ASCII base + combining mark stays 1")
        eq(displayWidth("☕ Cafe"), 7, "emoji SSID measures what the terminal paints")

        eq(displayWidth("abc"), 3, "ascii width")
        eq(displayWidth("你好"), 4, "CJK width = 2 cells each")
        eq(displayWidth("a你"), 3, "mixed width")

        eq(padTo("ab", 4), "ab  ", "padTo pads right")
        eq(padTo("hello", 3), "hel", "padTo truncates")
        eq(displayWidth(padTo("你", 3)), 3, "padTo wide char fills to width")
        eq(displayWidth(padTo("你好", 3)), 3, "padTo truncates wide without overflow")

        eq(padLeft("ab", 4), "  ab", "padLeft pads left")
        eq(padLeft("hello", 3), "hel", "padLeft truncates over-long to width")
        eq(displayWidth(padLeft("你", 3)), 3, "padLeft wide char fills to width")
        eq(displayWidth(padLeft("你好", 3)), 3, "padLeft truncates wide without overflow")

        // Frame bytes: erase each row BEFORE writing it, never after. A row as wide as
        // the terminal parks the cursor on its last cell, and ESC[K / ESC[J there erase it.
        eq(frameBytes(["ab", "c"], clear: false), "\u{1B}[H\u{1B}[2Kab\r\n\u{1B}[2Kc", "rows erased first, then written")
        eq(frameBytes(["a"], clear: true), "\u{1B}[2J\u{1B}[H\u{1B}[2Ka", "size change clears the screen first")
        ok(!frameBytes(["a", "b"], clear: false).contains("\u{1B}[K"), "no erase-to-end after a row")
        ok(!frameBytes(["a", "b"], clear: false).hasSuffix("\u{1B}[J"), "no erase-below after the last row")
    }

    // MARK: Terminal-safe SSID display

    static func testSanitize() {
        eq(sanitizeSSID("home-wifi"), "home-wifi", "printable name unchanged")
        eq(sanitizeSSID(""), "", "empty name stays empty")
        eq(sanitizeSSID("café 你好 😀"), "café 你好 😀", "Unicode printable names pass through")
        eq(sanitizeSSID("‹hidden›"), "‹hidden›", "the hidden marker is left intact")
        // An ANSI-escape attack: the ESC (C0) is replaced; the now-inert "[31m" stays
        // as plain text and can no longer recolour the terminal.
        eq(sanitizeSSID("evil\u{1B}[31mAP"), "evil·[31mAP", "ESC neutralised to placeholder")
        eq(sanitizeSSID("a\tb\nc\rd"), "a·b·c·d", "TAB / LF / CR neutralised")    // C0 < 0x20
        eq(sanitizeSSID("x\u{7F}y"), "x·y", "DEL (0x7F) neutralised")
        eq(sanitizeSSID("x\u{85}y"), "x·y", "C1 control (NEL, 0x85) neutralised")  // 0x80…0x9F
        // Format (Cf) scalars: painted in 0 columns but counted as 1, or reordering the row.
        eq(sanitizeSSID("Cafe\u{2060}"), "Cafe·", "word joiner (Cf) neutralised")
        eq(sanitizeSSID("\u{202E}live"), "·live", "right-to-left override (Cf) neutralised")
        eq(sanitizeSSID("a\u{2066}b\u{2069}"), "a·b·", "bidi isolates (Cf) neutralised")
        eq(sanitizeSSID("a\u{2028}b\u{2029}"), "a·b·", "line / paragraph separators neutralised")
        eq(displayWidth(sanitizeSSID("Cafe\u{2060}")), 5, "Cf placeholder is the one cell it is counted as")
        // Width preservation keeps table columns aligned regardless of escapes.
        eq(displayWidth(sanitizeSSID("a\u{1B}\u{7F}b")), 4, "sanitised name keeps display width")
    }

    // MARK: Scan-helper control dir (--scan-daemon argument)

    static func testDaemonDir() {
        let t = "/var/folders/ab/T/"
        // The shapes the front-end itself produces must keep working.
        ok(isDaemonControlDir(t + "wifiscan-daemon-4321/", tempRoot: t), "per-pid control dir accepted")
        ok(isDaemonControlDir(t + "wifiscan-daemon-4321", tempRoot: t), "trailing slash optional")
        ok(isDaemonControlDir(t + "wifiscan-daemon/", tempRoot: t), "no-pid fallback dir accepted")
        ok(isDaemonControlDir(t + "wifiscan-daemon-1", tempRoot: "/var/folders/ab/T"),
           "tempRoot trailing slash optional")
        // Everything else is refused — the daemon DELETES the dir it is handed, so a
        // hand-typed `--scan-daemon ~/Desktop` (or `.`) must never reach ScanDaemon.
        ok(!isDaemonControlDir("/Users/me/Desktop", tempRoot: t), "arbitrary absolute dir refused")
        ok(!isDaemonControlDir(".", tempRoot: t), "cwd refused")
        ok(!isDaemonControlDir("relative/wifiscan-daemon-1", tempRoot: t), "relative path refused")
        ok(!isDaemonControlDir(t + "wifiscan-daemon-1", tempRoot: "relative/T"), "relative tempRoot refused")
        ok(!isDaemonControlDir("/", tempRoot: t), "filesystem root refused")
        ok(!isDaemonControlDir(t, tempRoot: t), "the temp dir itself refused")
        ok(!isDaemonControlDir(t + "wifiscan-daemon-1/sub", tempRoot: t), "nested path refused")
        ok(!isDaemonControlDir("/var/folders/ab/X/wifiscan-daemon-1", tempRoot: t),
           "right shape, wrong parent refused")
        ok(!isDaemonControlDir(t + "../../../Users/me/Desktop", tempRoot: t), "traversal out of temp refused")
        ok(!isDaemonControlDir(t + "wifiscan-daemonX", tempRoot: t), "prefix without separator refused")
        ok(!isDaemonControlDir(t + "wifiscan-daemon-", tempRoot: t), "empty pid refused")
        ok(!isDaemonControlDir(t + "wifiscan-daemon-12a", tempRoot: t), "non-numeric pid refused")
        ok(!isDaemonControlDir(t + "notes", tempRoot: t), "unrelated dir inside temp refused")
    }

    // MARK: JSON output (--json array element)

    /// Encode one network the way --json does and decode it back to a dictionary.
    static func jsonObject(_ b: BSS, securityMode: Bool = false) -> [String: Any] {
        let enc = JSONEncoder(); enc.outputFormatting = [.sortedKeys]
        let data = try! enc.encode(NetworkJSON(b, ts: "2026-10-15T12:00:00.000Z", version: "1.0", securityMode: securityMode))
        return try! JSONSerialization.jsonObject(with: data) as! [String: Any]
    }

    static func testNetworkJSON() {
        eq(hexString([0x00, 0xAB, 0x7F]), "00ab7f", "hexString: lowercase, two digits per byte")
        eq(hexString([]), "", "hexString of nothing is empty")

        var rich = mk("Home", -48, 100, .ghz5, 80, noise: -92, sec: "WPA3", util: 0.25)
        rich.bssid = "aa:bb:cc:dd:ee:ff"
        rich.beaconInterval = 100
        rich.ibss = true
        rich.phyModes = ["11ax", "11ac"]
        rich.beacon = BeaconInfo(
            utilization: 0.25, stationCount: 7, admissionCapacity: 5000, country: "US",
            secondaryOffset: 1, wifiGen: 6, maxStreams: 4, bssColor: 19, pmf: "required",
            ciphers: ["CCMP-128"], akms: ["SAE"], amendments: ["11k", "11r", "11v"],
            apName: "AP\u{1B}1", vendors: ["Ubiquiti"], maxLegacyRateMbps: 54.0,
            ieCount: 12, ieBytes: 180, ieIDs: ["48", "255:35"]
        )
        let full = jsonObject(rich)
        eq(full["ssid"] as? String, "Home", "a printable name is unchanged")
        eq(full["ssidHex"] as? String, "486f6d65", "ssidHex carries the bytes as broadcast")
        eq(full["bssid"] as? String, "aa:bb:cc:dd:ee:ff", "bssid")
        eq(full["apName"] as? String, "AP·1", "apName is sanitized")
        eq(full["rssi"] as? Int, -48, "rssi")
        eq(full["noise"] as? Int, -92, "measured noise is present")
        eq(full["snr"] as? Int, 44, "snr when noise is measured")
        eq(full["channel"] as? Int, 100, "channel")
        eq(full["band"] as? String, "5 GHz", "band uses the long label")
        eq(full["widthMHz"] as? Int, 80, "width")
        eq(full["centerFreqMHz"] as? Int, 5500, "centerFreqMHz")
        eq(full["freqSpanMHz"] as? [Int], [5490, 5570], "freqSpanMHz")
        eq(full["dfs"] as? Bool, true, "ch 100 is DFS")
        eq(full["secondaryOffset"] as? String, "above", "secondaryOffset +1 → above")
        eq(full["security"] as? String, "WPA3", "security")
        eq(full["pmf"] as? String, "required", "pmf")
        eq(full["ciphers"] as? [String], ["CCMP-128"], "ciphers")
        eq(full["akms"] as? [String], ["SAE"], "akms")
        eq(full["hidden"] as? Bool, false, "hidden flag")
        eq(full["ibss"] as? Bool, true, "ibss flag")
        eq(full["wifiGen"] as? String, "Wi-Fi 6 (802.11ax)", "wifiGen")
        eq(full["phyModes"] as? [String], ["11ax", "11ac"], "phyModes")
        eq(full["streams"] as? Int, 4, "streams")
        eq(full["bssColor"] as? Int, 19, "bssColor")
        eq(full["beaconIntervalMs"] as? Int, 100, "beaconIntervalMs")
        eq(full["country"] as? String, "US", "country")
        eq(full["utilization"] as? Double, 0.25, "QBSS utilization when broadcast")
        eq(full["stations"] as? Int, 7, "stations")
        eq(full["admissionCapacity"] as? Int, 5000, "admissionCapacity")
        eq(full["amendments"] as? [String], ["11k", "11r", "11v"], "amendments")
        eq(full["vendors"] as? [String], ["Ubiquiti"], "vendors")
        eq(full["maxLegacyRateMbps"] as? Double, 54.0, "maxLegacyRateMbps")
        eq(full["ieCount"] as? Int, 12, "ieCount")
        eq(full["ieBytes"] as? Int, 180, "ieBytes")
        eq(full["ieIDs"] as? [String], ["48", "255:35"], "ieIDs")
        eq(full["ts"] as? String, "2026-10-15T12:00:00.000Z", "every object carries ts")
        eq(full["version"] as? String, "1.0", "every object carries version")
        ok(full["riskScore"] == nil && full["findings"] == nil && full["wpa1"] == nil && full["wps"] == nil,
           "Normal mode JSON omits Security mode fields")

        // Security mode JSON: pre-populated risk + wpa1 + wps, and fallback risk when nil.
        var secRich = rich
        secRich.beacon?.wpa1 = true
        secRich.beacon?.wps = WPSInfo(configured: true, locked: false, pinEnabled: true, manufacturer: "Acme")
        secRich.risk = assessNetwork(secRich)
        let secObj = jsonObject(secRich, securityMode: true)
        eq(secObj["wpa1"] as? Bool, true, "security JSON includes wpa1 when present")
        ok(secObj["wps"] != nil && secObj["riskScore"] as? Int != nil
           && secObj["riskLevel"] as? String != nil && secObj["riskGrade"] as? String != nil
           && (secObj["findings"] as? [[String: Any]])?.isEmpty == false,
           "security JSON includes risk score, level, grade, wps, findings")
        let secFallback = jsonObject(mk("PlainWPA3", -50, 36, .ghz5, sec: "WPA3"), securityMode: true)
        eq(secFallback["riskScore"] as? Int, 0, "security JSON computes risk when BSS.risk is nil")
        eq(secFallback["riskLevel"] as? String, "OK", "clean WPA3 → OK")
        eq(secFallback["riskGrade"] as? String, "A", "clean WPA3 → A")
        ok(secFallback["wpa1"] == nil && secFallback["wps"] == nil, "absent wpa1/wps omitted even in security JSON")

        // secondaryOffset below / none & unknown band omits centerFreqMHz/freqSpanMHz.
        var below = mk("b", -60, 11, .ghz24, 40); below.beacon = BeaconInfo(secondaryOffset: -1)
        eq(jsonObject(below)["secondaryOffset"] as? String, "below", "secondaryOffset -1 → below")
        var noneOff = mk("n", -60, 6, .ghz24, 20); noneOff.beacon = BeaconInfo(secondaryOffset: 0)
        eq(jsonObject(noneOff)["secondaryOffset"] as? String, "none", "secondaryOffset 0 → none")
        let unk = jsonObject(mk("u", -70, 0, .unknown))
        ok(unk["centerFreqMHz"] == nil && unk["freqSpanMHz"] == nil && unk["wifiGen"] == nil,
           "unknown band omits frequency and wifiGen")

        let bare = jsonObject(mk("x", -70, 6, .ghz24))
        ok(bare["noise"] == nil && bare["snr"] == nil && bare["utilization"] == nil
           && bare["ciphers"] == nil && bare["vendors"] == nil,
           "unmeasured noise / snr and absent IE fields are omitted, not null")

        // A hostile name: JSONEncoder escapes C0 but passes C1 (U+009B, the 8-bit CSI) and
        // Cf through, so `jq -r .ssid` used to print a live escape sequence.
        let evil = jsonObject(mk("ev\u{9B}31mil\u{202E}", -50, 1, .ghz24))
        eq(evil["ssid"] as? String, "ev·31mil·", "ssid is sanitized like the table")
        eq(evil["ssidHex"] as? String, "6576c29b33316d696ce280ae", "ssidHex keeps the raw bytes")

        let hidden = jsonObject(mk("‹hidden›", -60, 11, .ghz24, hidden: true))
        eq(hidden["ssid"] as? String, "‹hidden›", "a hidden network keeps the marker")
        ok(hidden["ssidHex"] == nil, "a hidden network has no ssidHex: the marker is not a name")
    }

    // MARK: Full signal detail card

    static func testDetail() {
        let was = Ansi.enabled
        defer { Ansi.enabled = was }
        Ansi.enabled = false

        // Connected 2.4 GHz HT40+ network with every field + history + active link + non-printable SSID.
        var full = mk("Home\u{1B}X", -48, 1, .ghz24, 40, noise: -92, sec: "WPA2/3", util: 0.4)
        full.bssid = "11:22:33:44:55:66"
        full.beaconInterval = 100
        full.phyModes = ["11ax", "11n"]
        full.beacon = BeaconInfo(
            utilization: 0.4, stationCount: 1, admissionCapacity: 25000, country: "US",
            secondaryOffset: 1, wifiGen: 6, maxStreams: 1, bssColor: 12, pmf: "capable",
            ciphers: ["CCMP-128"], akms: ["SAE", "PSK"], amendments: ["11k", "11v", "WMM"],
            apName: "Office-AP", vendors: ["Apple", "Broadcom"], maxLegacyRateMbps: 54.0,
            ieCount: 15, ieBytes: 210, ieIDs: ["0", "48", "255:35"]
        )
        let link = LinkInfo(txRateMbps: 866.7, txPowerMW: 25, phyMode: "11ax", hardwareAddress: "aa:bb:cc:dd:ee:ff")
        let fullLines = formatNetworkDetail(full, connSSID: "Home\u{1B}X", history: [-52, -48, -50], link: link)
        let joined = fullLines.joined(separator: "\n")
        ok(fullLines[0].contains("▸ Home·X") && fullLines[0].contains("[connected]"), "connected title + sanitized name")
        ok(joined.contains("SSID hex"), "sanitized SSID shows hex row")
        ok(joined.contains("Office-AP"), "AP name shown")
        ok(joined.contains("11:22:33:44:55:66"), "BSSID shown")
        ok(joined.contains("Country"), "Country shown")
        ok(joined.contains("SNR 44 dB"), "measured noise + SNR shown")
        ok(joined.contains("Session RSSI") && joined.contains("3 scans"), "history stats shown")
        ok(joined.contains("HT40 secondary") && joined.contains("above"), "HT40 secondary shown")
        ok(joined.contains("1 spatial stream") && !joined.contains("1 spatial streams"), "singular stream grammar")
        ok(joined.contains("1 station") && !joined.contains("1 stations"), "singular station grammar")
        ok(joined.contains("BSS color") && joined.contains("12"), "BSS color shown")
        ok(joined.contains("Beacon interval") && joined.contains("100 ms"), "beacon interval shown")
        ok(joined.contains("PMF capable"), "PMF shown")
        ok(joined.contains("CCMP-128") && joined.contains("SAE, PSK"), "ciphers & AKMs shown")
        ok(joined.contains("11k · 11v · WMM"), "amendments shown")
        ok(joined.contains("Apple, Broadcom"), "vendors shown")
        ok(joined.contains("15 elements (210 B)"), "IE summary shown")
        ok(joined.contains("Active link") && joined.contains("Tx 866.7 Mbps") && joined.contains("25 mW"), "active link shown")

        // Plural streams & stations + 5 GHz DFS + empty link.
        var dfsNet = mk("Corp5G", -62, 100, .ghz5, 80, sec: "WPA3-E")
        dfsNet.beacon = BeaconInfo(stationCount: 4, wifiGen: 6, maxStreams: 4)
        let dfsJoined = formatNetworkDetail(dfsNet, connSSID: "Corp5G", link: LinkInfo()).joined(separator: "\n")
        ok(dfsJoined.contains("DFS"), "DFS tag shown on 5 GHz DFS channel")
        ok(dfsJoined.contains("4 spatial streams") && dfsJoined.contains("4 stations"), "plural grammar")
        ok(!dfsJoined.contains("Active link"), "empty LinkInfo omits Active link row")

        // Minimal / hidden / IBSS / unknown band / unknown width / no beacon / no streams.
        var bare = mk("‹hidden›", -80, 0, .unknown, 0, sec: "Open", hidden: true)
        bare.ibss = true
        bare.phyModes = ["11g"]
        let bareLines = formatNetworkDetail(bare)
        let bareJoined = bareLines.joined(separator: "\n")
        ok(bareLines[0].contains("hidden") && bareLines[0].contains("IBSS / ad-hoc"), "hidden + IBSS tags")
        ok(bareJoined.contains("noise unmeasured") && bareJoined.contains("unknown width"), "unmeasured fallbacks")
        ok(bareJoined.contains("802.11g") && !bareJoined.contains("spatial stream"), "gen without streams")
        ok(!bareJoined.contains("Session RSSI") && !bareJoined.contains("QBSS load"), "absent optional rows omitted")

        // Plain network: no title tags and unknown Wi-Fi generation (omits Standard row).
        let plain = formatNetworkDetail(mk("PlainAP", -70, 6, .ghz24, 20))
        eq(plain[0], "PlainAP", "plain network has no bracketed tags")
        ok(!plain.joined(separator: "\n").contains("Standard"), "unknown Wi-Fi gen omits Standard row")

        // Security mode detail cards: clean (no findings), risky + full WPS + WPA1, unconfigured/locked WPS, empty WPS.
        let secClean = formatNetworkDetail(mk("SafeAP", -50, 36, .ghz5, sec: "WPA3"), securityMode: true).joined(separator: "\n")
        ok(secClean.contains("Risk score") && secClean.contains("OK 0/100 (Grade A)")
           && secClean.contains("no passive weaknesses"), "security detail for clean AP")

        var secRisky = mk("OldRouter", -55, 1, .ghz24, sec: "WPA2")
        secRisky.beacon = BeaconInfo(
            wpa1: true,
            wps: WPSInfo(configured: true, locked: false, pinEnabled: true, pbcEnabled: true,
                         manufacturer: "Linksys", modelName: "WRT")
        )
        secRisky.risk = assessNetwork(secRisky)
        let secRiskyTxt = formatNetworkDetail(secRisky, securityMode: true).joined(separator: "\n")
        ok(secRiskyTxt.contains("Risk score") && secRiskyTxt.contains("WPA1")
           && secRiskyTxt.contains("configured · unlocked · PIN · PBC")
           && secRiskyTxt.contains("Linksys / WRT")
           && secRiskyTxt.contains("Legacy WPA1"), "security detail shows findings, WPS state/device, WPA1")

        var secLocked = mk("LockedWPS", -55, 6, .ghz24, sec: "WPA3")
        secLocked.beacon = BeaconInfo(wps: WPSInfo(configured: false, locked: true))
        let secLockedTxt = formatNetworkDetail(secLocked, securityMode: true).joined(separator: "\n")
        ok(secLockedTxt.contains("unconfigured · locked") && !secLockedTxt.contains("WPS device"),
           "security detail shows unconfigured/locked WPS and omits device when no leak")

        var secEmptyWPS = mk("BareWPS", -55, 11, .ghz24, sec: "WPA3")
        secEmptyWPS.beacon = BeaconInfo(wps: WPSInfo())
        let secEmptyWPSTxt = formatNetworkDetail(secEmptyWPS, securityMode: true).joined(separator: "\n")
        ok(secEmptyWPSTxt.contains("WPS state") && secEmptyWPSTxt.contains("present"), "empty WPS renders as 'present'")
    }

    // MARK: ANSI styling, palette & clipping

    static func testAnsi() {
        let was = Ansi.enabled
        defer { Ansi.enabled = was }
        Ansi.enabled = true
        eq(Ansi.bold("x"), "\u{1B}[1mx\u{1B}[0m", "bold wraps in SGR 1")
        eq(Ansi.dim("x"), "\u{1B}[2mx\u{1B}[0m", "dim wraps in SGR 2")
        eq(Ansi.fg256("x", 39), "\u{1B}[38;5;39mx\u{1B}[0m", "fg256")
        eq(Ansi.bg256("x", 25), "\u{1B}[48;5;25mx\u{1B}[0m", "bg256")
        eq(Ansi.fgRGB("x", (1, 2, 3)), "\u{1B}[38;2;1;2;3mx\u{1B}[0m", "fgRGB")
        // Clipping: escapes are copied whole and cost no width; a cut re-appends a reset.
        let red = Ansi.fg256("abcdef", 196)
        eq(clipAnsi(red, 3), "\u{1B}[38;5;196mabc\u{1B}[0m", "a cut keeps the colour and resets after it")
        eq(clipAnsi(red, 6), red, "a string that fits is untouched")
        eq(clipAnsi("你好x", 3), "你\u{1B}[0m", "a wide glyph that would straddle the edge is dropped whole")
        eq(clipAnsi("abc", 0), "", "zero columns → empty")
        eq(clipAnsi("ab\u{1B}[0", 5), "ab\u{1B}[0", "an unterminated escape at the end is copied as-is")
        Ansi.enabled = false
        eq(Ansi.bold("x"), "x", "colour off → plain text")
        eq(clipAnsi("abcdef", 3), "abc", "colour off → no reset after a cut")

        eq(loadColor(0.1), 46, "quiet → green")
        eq(loadColor(0.3), 82, "light → light green")
        eq(loadColor(0.6), 226, "moderate → yellow")
        eq(loadColor(0.8), 208, "busy → orange")
        eq(loadColor(1.0), 196, "busiest → red")
        ok(Set([Pal.label, Pal.value, Pal.text, Pal.heading, Pal.accent, Pal.best, Pal.warn, Pal.error,
                Pal.scanning, Pal.badgeFg, Pal.badgeBg]).count == 11, "palette roles are distinct colours")
    }

    // MARK: Survey report (--report)

    /// Tests/Fixtures/survey.jsonl: three real scans at 08:05, 08:20 and 21:10 UTC on
    /// 2026-10-14, plus a truncated line and a line with an impossible RSSI (both dropped).
    static let fixtureURL = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("Fixtures/survey.jsonl")

    static func testReport() {
        let was = Ansi.enabled
        defer { Ansi.enabled = was }
        Ansi.enabled = false

        let raw = try! String(contentsOf: fixtureURL, encoding: .utf8)
        let scans = Survey.parseLog(raw)
        eq(scans.count, 3, "fixture: the truncated line and the impossible RSSI are dropped")

        var utc = Calendar(identifier: .gregorian)
        utc.timeZone = TimeZone(identifier: "UTC")!
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.timeZone = TimeZone(identifier: "UTC")
        df.dateFormat = "yyyy-MM-dd HH:mm"
        func report(_ s: [SurveyScan], excluding: Set<String> = []) -> [String] {
            Survey.reportLines(s, excluding: excluding,
                               hourOf: { utc.component(.hour, from: Date(timeIntervalSince1970: $0)) },
                               dateText: { df.string(from: Date(timeIntervalSince1970: $0)) })
        }
        // 2.4 GHz: "Home" on ch 1 is the recorded `conn`, so it is ignored and ch 1 reads
        // clean in both hours. 5 GHz: an 80 MHz AP on 36–48 at 08:00 (in one of the two
        // 08:xx scans, at 50% airtime) and a 20 MHz AP on 149 at 21:00 — so the cleanest
        // channel flips between hours, and the all-day pick is 153, clean in both.
        eq(report(scans), [
            "wifiscan survey — 3 scans, 2026-10-14 08:05 → 2026-10-14 21:10",
            "ignoring your networks: Home",
            "",
            "▎ 2.4 GHz  (1/6/11 only)",
            "   08:00  ch 1       clean  (2 scans)",
            "   21:00  ch 1       clean  (1 scans)",
            "  all-day pick: ch 1  (worst hour clean)",
            "",
            "▎ 5 GHz  (non-DFS)",
            "   08:00  ch 149     clean  (2 scans)",
            "   21:00  ch 36      clean  (1 scans)",
            "  all-day pick: ch 153  (worst hour clean)",
        ], "fixture report: per-hour cleanest channel and the minimax pick, per band seen")

        // Without the conn exclusion, your own AP repels the 2.4 GHz pick off its channel.
        let noConn = scans.map { SurveyScan(ts: $0.ts, nets: $0.nets) }
        let lines = report(noConn)
        eq(lines[1], "no networks excluded — this log records no connected SSID; pass --exclude-ssid to keep your own AP out",
           "a log without conn says why nothing is excluded")
        eq(lines[6], "  all-day pick: ch 6  (worst hour -55dBm)", "your own AP on ch 1 now repels the pick off it")
        eq(report(noConn, excluding: ["Home"])[1], "ignoring your networks: Home", "--exclude-ssid fills the gap")
        eq(report(noConn, excluding: ["evil\u{1B}[2J"])[1], "ignoring your networks: evil·[2J",
           "excluded names are sanitized before they are printed")

        eq(report([]), [], "no scans → no report")
        eq(report([SurveyScan(ts: 0, nets: [SurveyNet(mk("x", -50, 37, .ghz6))])]).last,
           "  all-day pick: ch 5  (worst hour clean)", "a 6 GHz-only log reports the PSC channels")

        eq(Survey.loadText(0), "clean", "no energy → clean")
        eq(Survey.loadText(1e-7), "-70dBm", "energy → dBm")
        eq(Survey.parseLog("").count, 0, "an empty log → no scans")
        eq(Survey.parseLog("{\"ts\":1,\"nets\":[]}\r\n\n{\"ts\":2,\"nets\":[]}").map { $0.ts }, [1, 2],
           "blank lines and CRLF endings are skipped")

        Ansi.enabled = true
        ok(report(scans)[0].hasPrefix("\u{1B}[1m"), "the header is bold when colour is on")
    }

    // MARK: Keyboard / mouse input

    static func testCSI() {
        let b = { (s: String) in Array(s.utf8) }
        ok(isCSIFinal(0x41) && isCSIFinal(0x7E) && isCSIFinal(0x40), "A, ~ and @ end a CSI sequence")
        ok(!isCSIFinal(0x3B) && !isCSIFinal(0x35) && !isCSIFinal(0x7F), "; digits and DEL do not")
        eq(decodeCSI(b("A")), .key("k"), "↑ → k")
        eq(decodeCSI(b("B")), .key("j"), "↓ → j")
        eq(decodeCSI(b("5~")), .key("u"), "PgUp → u")
        eq(decodeCSI(b("6~")), .key("d"), "PgDn → d")
        eq(decodeCSI(b("C")), .none, "→ has no binding")
        eq(decodeCSI(b("1;5A")), .none, "a modified arrow (Ctrl-↑) is not a bare ↑")
        eq(decodeCSI([]), .none, "an empty body decodes to nothing")
        eq(decodeCSI(b("<0;12;7M")), .mouse(MouseEvent(button: 0, col: 12, row: 7, press: true)), "SGR press")
        eq(decodeCSI(b("<65;3;4m")), .mouse(MouseEvent(button: 65, col: 3, row: 4, press: false)), "SGR release / wheel")
        eq(decodeCSI(b("<0;12M")), .none, "a mouse report missing a field is dropped")
        eq(decodeCSI(b("<0;12;7X")), .none, "a < sequence with another final byte is not a mouse report")
    }

    // MARK: Command line

    static func testArguments() {
        func err(_ a: [String]) -> String? {
            if case .failure(let e) = parseArguments(a) { return e.message }
            return nil
        }
        eq(parseArguments([]), .success(Options()), "no flags → TUI")
        eq(parseArguments(["--once"]), .success(Options(mode: .once)), "--once")
        eq(parseArguments(["--once", "--verbose"]), .success(Options(mode: .once, verbose: true)), "--once --verbose")
        eq(parseArguments(["--once", "-v"]), .success(Options(mode: .once, verbose: true)), "--once -v")
        eq(parseArguments(["--audit"]), .success(Options(mode: .audit, security: true)), "--audit enables security mode")
        eq(parseArguments(["--security"]), .success(Options(mode: .tui, security: true)), "--security TUI")
        eq(parseArguments(["-S"]), .success(Options(mode: .tui, security: true)), "-S TUI")
        eq(parseArguments(["--once", "--security"]), .success(Options(mode: .once, security: true)), "--once --security")
        eq(parseArguments(["--json", "-S"]), .success(Options(mode: .json, security: true)), "--json -S")
        eq(parseArguments(["--json"]), .success(Options(mode: .json)), "--json")
        eq(parseArguments(["--diag"]), .success(Options(mode: .diag)), "--diag")
        eq(parseArguments(["--json", "--json"]), .success(Options(mode: .json)), "repeating a mode is harmless")
        eq(parseArguments(["--report", "~/s.jsonl"]), .success(Options(mode: .report, reportPath: "~/s.jsonl")),
           "--report FILE, path as typed (main expands ~)")
        eq(parseArguments(["--help"]), .success(Options(mode: .help)), "--help")
        eq(parseArguments(["-h"]), .success(Options(mode: .help)), "-h")
        eq(parseArguments(["--bogus", "--help"]), .success(Options(mode: .help)), "--help anywhere wins, as before")
        eq(parseArguments(["--version"]), .success(Options(mode: .version)), "--version")
        eq(parseArguments(["--json", "-V"]), .success(Options(mode: .version)), "-V wins over a mode")

        eq(parseArguments(["--json", "--band", "5", "--sort", "chan", "--exclude-ssid", "a,b", "--exclude-ssid", "c",
                           "--log", "s.jsonl"]),
           .success(Options(mode: .json, band: .some(.ghz5), sort: .channel, excludeSSIDs: ["a", "b", "c"], logPath: "s.jsonl")),
           "valued options, exclusions accumulate")
        eq(parseArguments(["--band", "all"]), .success(Options(band: .some(nil))), "--band all → an explicit no-filter")
        eq(parseArguments(["--band", "2.4"]).map { $0.band }, .success(.some(.ghz24)), "--band 2.4")

        // Two modes used to resolve silently: `--diag --json` ran the diagnostics and exited
        // 0, so a script expecting JSON parsed text.
        eq(err(["--diag", "--json"]), "error: --diag and --json are mutually exclusive (see --help)", "two modes")
        eq(err(["--once", "--report", "x"]), "error: --once and --report are mutually exclusive (see --help)",
           "--report is a mode too")
        eq(err(["--audit", "--json"]), "error: --audit and --json are mutually exclusive (see --help)",
           "--audit is mutually exclusive with other modes")

        eq(err(["--band"]), "error: --band needs 2.4|5|6|all (see --help)", "--band without a value")
        eq(err(["--band", "7"]), "error: --band needs 2.4|5|6|all (see --help)", "--band unknown")
        eq(err(["--sort", "colour"]), "error: --sort needs power|snr|channel|name|band|width|security|load|gen|sta|risk (see --help)",
           "--sort unknown")
        eq(err(["--exclude-ssid", ""]), "error: --exclude-ssid needs a network name (see --help)", "--exclude-ssid empty")
        eq(err(["--log"]), "error: --log needs a file path (see --help)", "--log without a value")
        eq(err(["--report"]), "error: --report needs a file path (see --help)", "--report without a value")
        eq(err(["--fast"]), "error: unknown option '--fast' (see --help)", "unknown flag")

        // Every --sort name maps to a key, and every key's prefs name maps back to it.
        for k in [SortKey.power, .snr, .channel, .name, .band, .width, .security, .util, .gen, .stations, .risk] {
            eq(sortNames[k.label.lowercased()], k, "prefs round-trip for \(k.label)")
        }
        eq(cmpDir(1.5, 2.5, desc: true), 1, "cmpDir works on Double too")
    }
}
