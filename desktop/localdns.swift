// The localdns desktop app: a small window over the localdns command.
//
// The app itself has no special rights. Changes run the installed command as
// root, and macOS asks for a password each time.

import AppKit
import Combine
import CryptoKit
import SwiftUI

/// The installed command. Only root can replace it, so it is safe to run as root.
let tool = "/Library/PrivilegedHelperTools/localdns"

// MARK: - Talking to the command

struct ListStats: Decodable {
    var source: String
    var domains: Int
    var error: String?
}

/// How the queries were answered. Together they are all queries.
struct Answers: Decodable {
    var fromMemory = 0
    var asked = 0
    var blocked = 0
    var local = 0
    var failed = 0
    var refused = 0
}

struct LookupTime: Decodable {
    var ms: Double
    var count: Int
}

struct Usage: Decodable {
    var memoryBytes: Int64
    var cpuPercent: Double
    var diskBytes: Int64
    var receivedBytes: Int64
    var sentBytes: Int64
    var answersInMemory: Int
    var memoryAnswerMs: Double
    var lookupDirect: LookupTime
    var lookupTor: LookupTime
}

struct Stats: Decodable {
    var uptimeSeconds: Int
    var usage: Usage
    var since: Double
    var queries: Int
    var sent: Int
    var answers: Answers
    var blockLists: [ListStats]
}

struct NameActivity: Decodable {
    var name: String
    var kind: String
    var questions: Int
    var fromMemory: Int
    var blocked: Int
    var sent: Int
}

struct SiteActivity: Decodable {
    var site: String
    var questions: Int
    var fromMemory: Int
    var blocked: Int
    var sent: Int
    var names: [NameActivity]
}

struct KindActivity: Decodable {
    var kind: String
    var questions: Int
    var sent: Int
}

struct Activity: Decodable {
    var sites: [SiteActivity]
    var kinds: [KindActivity]
}

struct Status: Decodable {
    var version = ""
    var running = false
    var inUse = false
    var tor = false
    var torReady = false
    var torIncluded = false
    var torInstalled = false
    var blockAds = false
    var blockLists: [String] = []
    var rememberSeconds = 3600
    var recordNames = false
    var dnssec = false
    var stats: Stats?
    var activity: Activity?

    static func parse(_ data: Data) throws -> Status {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(Status.self, from: data)
    }
}

struct Failure: Error {
    var message: String
}

/// Runs a program and returns what it printed. Do not call on the main thread.
func run(_ path: String, _ arguments: [String]) throws -> Data {
    let process = Process()
    let output = Pipe()
    let errors = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    FileManager.default.createFile(atPath: errors.path, contents: nil)
    defer { try? FileManager.default.removeItem(at: errors) }
    process.executableURL = URL(fileURLWithPath: path)
    process.arguments = arguments
    process.standardOutput = output
    process.standardError = try FileHandle(forWritingTo: errors)
    try process.run()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    if process.terminationStatus != 0 {
        let text = (try? String(contentsOf: errors, encoding: .utf8)) ?? ""
        throw Failure(message: text.trimmingCharacters(in: .whitespacesAndNewlines))
    }
    return data
}

/// Makes text one single word for the shell, whatever is in it.
func shellQuoted(_ text: String) -> String {
    "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

func shellCommand(_ commands: [[String]]) -> String {
    commands.map { ([tool] + $0).map(shellQuoted).joined(separator: " ") }.joined(separator: " && ")
}

/// Runs localdns commands as root, stopping at the first that fails. Returns
/// false if the password prompt was cancelled.
func runAsRoot(_ commands: [[String]]) throws -> Bool {
    do {
        // The command is passed as an argument, never as part of the script.
        _ = try run("/usr/bin/osascript", [
            "-e", "on run argv",
            "-e", "do shell script (item 1 of argv) with prompt \"localdns wants to change its settings.\" with administrator privileges",
            "-e", "end run",
            shellCommand(commands),
        ])
        return true
    } catch let failure as Failure {
        if failure.message.contains("(-128)") { return false }
        // "12:34: execution error: <message> (1)"
        var text = failure.message
        if let range = text.range(of: "execution error: ") { text = String(text[range.upperBound...]) }
        text = text.replacingOccurrences(of: #" \(\d+\)$"#, with: "", options: .regularExpression)
        throw Failure(message: text)
    }
}

let brew = ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"].first(where: FileManager.default.isExecutableFile)

/// Homebrew's Tor.
func isTorInstalled() -> Bool {
    guard let brew else { return false }
    return FileManager.default.isExecutableFile(atPath: (brew as NSString).deletingLastPathComponent + "/tor")
}

let torExplanation = """
    This sets up the Tor network program that came with localdns. It is not Tor Browser, and it stays off until you turn on the switch.

    Your DNS provider then no longer sees your address. Websites still do, because only lookups use Tor. Lookups become slower.

    Some workplaces and countries do not allow Tor. Whether you may use it, and keeping it up to date with Check for Updates, is your responsibility.

    This product is not endorsed or sponsored by, or affiliated with, the Tor Project. Tor is a trademark of The Tor Project.
    """

// MARK: - State

enum Tab: String, CaseIterable {
    case settings = "Settings"
    case activity = "Activity"
    case usage = "Usage"
}

/// What the spreadsheet of websites lists.
enum Sheet: String, CaseIterable {
    case websites = "Websites"
    case names = "Full names"
    case kinds = "Kinds"
}

enum Appearance: String, CaseIterable {
    case system = "Same as Mac"
    case light = "Light"
    case dark = "Dark"

    var look: NSAppearance? {
        switch self {
        case .system: return nil
        case .light: return NSAppearance(named: .aqua)
        case .dark: return NSAppearance(named: .darkAqua)
        }
    }
}

@MainActor
final class Model: ObservableObject {
    @Published var drawer = false
    @Published var sheet = Sheet.websites
    @Published var filter = ""
    @Published var appearance = Appearance(rawValue: UserDefaults.standard.string(forKey: "appearance") ?? "") ?? .system {
        didSet {
            UserDefaults.standard.set(appearance.rawValue, forKey: "appearance")
            NSApplication.shared.appearance = appearance.look
        }
    }
    /// Called when a change failed, which must be seen even with the window closed.
    var onFailure: () -> Void = {}
    @Published var status = Status()
    @Published var installed = true
    @Published var working: String?
    @Published var problem: String?
    // Kept here and not as @State in the view, because @State needs all of Xcode
    // to build and not just the command line tools.
    @Published var newList = ""
    @Published var tab = Tab.settings
    @Published var askedToForget = false
    @Published var askedToInstallTor = false

    func refresh() async {
        guard FileManager.default.isExecutableFile(atPath: tool) else {
            installed = false
            return
        }
        installed = true
        do {
            let new = try await Task.detached { try Status.parse(run(tool, ["status", "--json"])) }.value
            if working == nil { status = new }
        } catch let failure as Failure {
            problem = failure.message
        } catch {
            problem = "The app and the installed localdns do not match. Run the installer again."
        }
    }

    func perform(_ what: String, _ commands: [[String]], startTorFirst: Bool = false, then done: (() -> Void)? = nil) {
        guard working == nil else { return }
        working = what
        problem = nil
        Task {
            do {
                if startTorFirst { try await startTor() }
                if try await Task.detached(operation: { try runAsRoot(commands) }).value { done?() }
            } catch let failure as Failure {
                problem = failure.message
            } catch {
                problem = error.localizedDescription
            }
            working = nil
            if problem != nil { onFailure() }
            await refresh()
        }
    }

    /// Tor belongs to the user, not to root, so this needs no password.
    private func startTor() async throws {
        if status.torReady || status.torInstalled { return } // localdns starts its own Tor itself
        guard let brew, isTorInstalled() else {
            throw Failure(message: "Tor is not installed.")
        }
        _ = try await Task.detached { try run(brew, ["services", "start", "tor"]) }.value
        for _ in 0..<20 {
            let answers = await Task.detached { (try? run("/usr/bin/nc", ["-z", "127.0.0.1", "9050"])) != nil }.value
            if answers { return }
            try await Task.sleep(for: .milliseconds(500))
        }
        throw Failure(message: "Tor was started but does not answer.")
    }

    func setRunning(_ on: Bool) {
        perform(on ? "Starting" : "Stopping", [[on ? "start" : "stop"]], startTorFirst: on && status.tor)
    }

    /// Without any Tor, the switch would only stop all lookups.
    var hasTor: Bool { status.tor || status.torReady || status.torInstalled || isTorInstalled() }

    func installTor() { perform("Installing Tor", [["tor", "install"]]) }
    func removeTor() { perform("Removing Tor", [["tor", "remove"]]) }

    func setTor(_ on: Bool) {
        perform(on ? "Switching to Tor" : "Switching to direct lookups", [["tor", on ? "on" : "off"], ["restart"]], startTorFirst: on)
    }

    func setBlocking(_ on: Bool) {
        perform(on ? "Turning ad blocking on" : "Turning ad blocking off", [["block", on ? "on" : "off"], ["restart"]])
    }

    func setChecking(_ on: Bool) {
        perform(on ? "Turning signature checks on" : "Turning signature checks off", [["dnssec", on ? "on" : "off"], ["restart"]])
    }

    func setRemember(_ seconds: Int) {
        perform("Changing how long answers are kept", [["remember", "\(seconds)s"], ["restart"]])
    }

    func setRecording(_ on: Bool) {
        perform(on ? "Turning the website list on" : "Turning the website list off", [["activity", on ? "on" : "off"], ["restart"]])
    }

    func forget() {
        perform("Forgetting all answers", [["forget"]])
    }

    func uninstall() {
        perform("Removing localdns", [["uninstall"]]) {
            if let own = Bundle.main.bundleIdentifier { UserDefaults.standard.removePersistentDomain(forName: own) }
            NSApplication.shared.terminate(nil)
        }
    }

    func addList(_ source: String) {
        perform("Adding the list", [["lists", "add", source], ["restart"]])
    }

    func removeList(_ source: String) {
        perform("Removing the list", [["lists", "remove", source], ["restart"]])
    }
}

// MARK: - Window

struct ContentView: View {
    @ObservedObject var model: Model

    static let width: CGFloat = 460
    static let drawerWidth: CGFloat = 720

    private var open: Bool { model.drawer && model.installed }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if model.installed { controls } else { notInstalled }
        }
        .padding(20)
        .frame(width: Self.width)
        .fixedSize(horizontal: false, vertical: true)
        .frame(minHeight: open ? 480 : 0, alignment: .top)
        .frame(width: open ? Self.width + Self.drawerWidth : Self.width, alignment: .leading)
        // On top, so that the drawer is exactly as high as the rest.
        .overlay(alignment: .trailing) {
            if open {
                HStack(spacing: 0) {
                    Divider()
                    WebsitesView(model: model)
                }
                .frame(width: Self.drawerWidth)
            }
        }
    }

    private var notInstalled: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("localdns is not installed").font(.headline)
            Text("Open the localdns installer again. You can get it from:")
            Text("https://github.com/bithubakkount/dns/releases").textSelection(.enabled)
        }
    }

    @ViewBuilder private var controls: some View {
        HStack(spacing: 12) {
            Circle().fill(light).frame(width: 12, height: 12).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(headline).font(.headline)
                Text(detail).font(.subheadline).foregroundStyle(.secondary)
            }
            Spacer()
            toggle("localdns", model.status.running && model.status.inUse, model.setRunning).labelsHidden()
        }
        HStack {
            Picker("View", selection: $model.tab) {
                ForEach(Tab.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize()
            Spacer()
            Button { model.drawer.toggle() } label: { Label("Websites", systemImage: "sidebar.right") }
                .help(model.drawer ? "Hide the list of websites" : "Show the list of websites")
        }
        switch model.tab {
        case .settings: settings
        case .activity: ActivityView(model: model)
        case .usage: UsageView(model: model)
        }
        if let problem = model.problem {
            Text(problem).font(.callout).foregroundStyle(.red).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder private var settings: some View {
        VStack(alignment: .leading, spacing: 4) {
            row("Send lookups through Tor", "Hides your address from the DNS provider, not from websites. Slower.",
                model.status.tor, model.setTor)
                .disabled(!model.hasTor)
            if !model.hasTor {
                if model.status.torIncluded {
                    Button("Install Tor…") { model.askedToInstallTor = true }
                        .buttonStyle(.link).font(.caption).disabled(model.working != nil)
                } else {
                    Text("Tor is not installed. The installer on the localdns page on GitHub includes it.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            } else if model.status.torInstalled && !model.status.tor {
                Button("Remove Tor", action: model.removeTor)
                    .buttonStyle(.link).font(.caption).disabled(model.working != nil)
            }
        }
        .confirmationDialog("Install Tor?", isPresented: $model.askedToInstallTor) {
            Button("Install Tor", action: model.installTor)
        } message: {
            Text(torExplanation)
        }
        row("Block ads and trackers", blockingDetail, model.status.blockAds, model.setBlocking)
        row("Check signatures here (DNSSEC)", "Not even the DNS provider can change signed domains. More requests.",
            model.status.dnssec, model.setChecking)
        lists
        Divider()
        memory
        Divider()
        HStack {
            Text("Appearance")
            Spacer()
            Picker("Appearance", selection: $model.appearance) {
                ForEach(Appearance.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize()
        }
    }

    private var memory: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("Remember answers for at least")
                Text("Longer means fewer requests. If a site stops loading, forget the answers.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            VStack(alignment: .trailing) {
                Picker("Remember", selection: Binding(get: { model.status.rememberSeconds }, set: model.setRemember)) {
                    ForEach(rememberChoices, id: \.self) { Text(rememberName($0)).tag($0) }
                }
                .labelsHidden().fixedSize()
                Button("Forget Everything…") { model.askedToForget = true }.disabled(!model.status.running)
            }
        }
        .disabled(model.working != nil)
        .confirmationDialog("Forget all remembered answers?", isPresented: $model.askedToForget) {
            Button("Forget Everything", role: .destructive, action: model.forget)
        } message: {
            Text("This also clears the counts. Sites load a little slower until their answers are remembered again.")
        }
    }

    private var rememberChoices: [Int] {
        let usual = [1, 3600, 6 * 3600, 24 * 3600]
        return usual.contains(model.status.rememberSeconds) ? usual : (usual + [model.status.rememberSeconds]).sorted()
    }

    private func rememberName(_ seconds: Int) -> String {
        if seconds == 1 { return "as long as each site says" }
        return Duration.seconds(seconds).formatted(.units(allowed: [.days, .hours, .minutes, .seconds], width: .wide))
    }

    private var lists: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Block lists").font(.subheadline.bold())
            if model.status.blockLists.isEmpty {
                Text("None. Nothing is blocked without a list.").font(.callout).foregroundStyle(.secondary)
            }
            ForEach(model.status.blockLists, id: \.self) { source in
                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(source).lineLimit(1).truncationMode(.middle).help(source)
                        if let note = note(for: source) {
                            Text(note.text).font(.caption).foregroundStyle(note.bad ? .red : .secondary)
                        }
                    }
                    Spacer()
                    Button { model.removeList(source) } label: { Image(systemName: "minus.circle") }
                        .buttonStyle(.borderless).help("Remove this list")
                        .accessibilityLabel("Remove \(source)")
                }
            }
            HStack {
                TextField("https://address of a list", text: $model.newList).onSubmit(add)
                Button("Add", action: add).disabled(!canAdd)
            }
        }
        .disabled(model.working != nil)
    }

    private var trimmed: String { model.newList.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var canAdd: Bool { trimmed.hasPrefix("https://") || trimmed.hasPrefix("/") }

    private func add() {
        guard canAdd else { return }
        model.addList(trimmed)
        model.newList = ""
    }

    private func note(for source: String) -> (text: String, bad: Bool)? {
        guard model.status.blockAds, model.status.running else { return nil }
        guard let list = model.status.stats?.blockLists.first(where: { $0.source == source }) else { return ("Loading", false) }
        if let error = list.error { return ("Could not be loaded: \(error)", true) }
        return ("\(list.domains.formatted()) domains", false)
    }

    private func row(_ title: String, _ detail: String, _ on: Bool, _ change: @escaping (Bool) -> Void) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            toggle(title, on, change).labelsHidden()
        }
    }

    /// Shows the real state. It only moves once the change has happened.
    private func toggle(_ title: String, _ on: Bool, _ change: @escaping (Bool) -> Void) -> some View {
        Toggle(title, isOn: Binding(get: { on }, set: change)).toggleStyle(.switch).disabled(model.working != nil)
    }

    private var light: Color {
        if model.working != nil { return .yellow }
        if model.status.running { return model.status.inUse ? .green : .orange }
        return .gray
    }

    private var headline: String {
        if let working = model.working { return working + "…" }
        if model.status.running { return model.status.inUse ? "localdns is on" : "Running, but not used by this Mac" }
        return "localdns is off"
    }

    private var detail: String {
        if model.working != nil { return "This can take a minute." }
        guard model.status.running else { return "This Mac uses its normal DNS." }
        guard model.status.inUse else { return "Switch it on to use it." }
        guard let stats = model.status.stats else { return "" }
        return "\(stats.queries.formatted()) queries, \(stats.sent.formatted()) requests sent out"
    }

    private var blockingDetail: String {
        guard model.status.blockAds, let stats = model.status.stats else { return "Uses the lists below." }
        return "\(stats.answers.blocked.formatted()) blocked so far."
    }
}

struct UsageView: View {
    @ObservedObject var model: Model

    var body: some View {
        if let stats = model.status.stats {
            VStack(alignment: .leading, spacing: 14) {
                Text("What localdns uses").font(.subheadline.bold())
                line("Memory", bytes(stats.usage.memoryBytes), "In use right now")
                line("Processor", stats.usage.cpuPercent.formatted(.number.precision(.fractionLength(2))) + "%", "Average, of one core")
                line("Disk", bytes(stats.usage.diskBytes), "Saved answers and block lists")
                line("Downloaded", bytes(stats.usage.receivedBytes), "Answers and block lists")
                line("Uploaded", bytes(stats.usage.sentBytes), "Queries")
                Divider()
                Text("What you get").font(.subheadline.bold())
                line("Answer from memory", milliseconds(stats.usage.memoryAnswerMs), "Average time")
                line("Looked up without Tor", milliseconds(stats.usage.lookupDirect.ms), lookups(stats.usage.lookupDirect))
                line("Looked up through Tor", milliseconds(stats.usage.lookupTor.ms), lookups(stats.usage.lookupTor))
                line("Answers in memory", stats.usage.answersInMemory.formatted(), "Ready to use")
                Text("Counted since localdns last started, \(running(stats.uptimeSeconds)) ago. The two lookup times are kept when you switch Tor on or off.")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else {
            Text("localdns is off, so it uses nothing.").foregroundStyle(.secondary)
        }
    }

    private func line(_ title: String, _ value: String, _ detail: String) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Text(value).font(.title3).monospacedDigit()
        }
    }

    private func lookups(_ time: LookupTime) -> String {
        time.count == 0 ? "Nothing measured yet" : "Average of \(time.count.formatted())"
    }

    private func bytes(_ count: Int64) -> String { count.formatted(.byteCount(style: .file)) }

    private func milliseconds(_ time: Double) -> String {
        time == 0 ? "–" : time.formatted(.number.precision(.fractionLength(time < 10 ? 2 : 0))) + " ms"
    }

    private func running(_ seconds: Int) -> String {
        Duration.seconds(max(60, seconds)).formatted(.units(allowed: [.days, .hours, .minutes], width: .wide, maximumUnitCount: 2))
    }
}

struct ActivityView: View {
    @ObservedObject var model: Model

    var body: some View {
        if let stats = model.status.stats {
            VStack(alignment: .leading, spacing: 14) {
                summary(stats)
                Divider()
                names
            }
        } else {
            Text("Nothing to show while localdns is off.").foregroundStyle(.secondary)
        }
    }

    private func summary(_ stats: Stats) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Queries from this Mac since \(Date(timeIntervalSince1970: stats.since).formatted(date: .abbreviated, time: .shortened))")
                .font(.subheadline.bold())
            Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 4) {
                line("Answered from memory", stats.answers.fromMemory, of: stats.queries)
                line("Blocked", stats.answers.blocked, of: stats.queries)
                line("Answered by localdns itself", stats.answers.local, of: stats.queries)
                line("Had to be looked up", stats.answers.asked, of: stats.queries)
                if stats.answers.failed + stats.answers.refused > 0 {
                    line("Failed or refused", stats.answers.failed + stats.answers.refused, of: stats.queries)
                }
                Divider()
                line("All queries", stats.queries, of: 0).bold()
            }
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Requests sent to the internet").bold()
                    Text("With refreshes and retries in the background").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Text(stats.sent.formatted()).font(.title2.bold()).monospacedDigit()
            }
            .padding(10)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
        }
    }

    private func line(_ title: String, _ count: Int, of all: Int) -> some View {
        GridRow {
            Text(title).frame(maxWidth: .infinity, alignment: .leading)
            Text(count.formatted()).monospacedDigit().gridColumnAlignment(.trailing)
            Text(all > 0 ? (Double(count) / Double(all)).formatted(.percent.precision(.fractionLength(0))) : "")
                .monospacedDigit().foregroundStyle(.secondary).gridColumnAlignment(.trailing)
        }
    }

    private var names: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("Count per website")
                Text("The list shows what you do online. It is never saved, and other programs on this Mac can read it.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Toggle("Count per website", isOn: Binding(get: { model.status.recordNames }, set: model.setRecording))
                .toggleStyle(.switch).labelsHidden().disabled(model.working != nil)
        }
    }
}

// MARK: - The drawer

struct WebsitesView: View {
    @ObservedObject var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Picker("List", selection: $model.sheet) {
                    ForEach(Sheet.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented).labelsHidden().fixedSize()
                Spacer()
                TextField("Filter", text: $model.filter).textFieldStyle(.roundedBorder).frame(width: 180)
            }
            if let activity = model.status.activity {
                let rows = Self.rows(activity, model.sheet, model.filter)
                Spreadsheet(columns: Self.columns(model.sheet), rows: rows)
                Text("\(rows.count.formatted()) rows. Click a heading to sort. Copied rows can be pasted into Numbers or Excel."
                    + (model.sheet == .kinds ? " Kinds are guessed from the names." : ""))
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                VStack(spacing: 10) {
                    Text(explanation).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    if model.status.running && !model.status.recordNames {
                        Button("Count per Website") { model.setRecording(true) }.disabled(model.working != nil)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .padding(16)
    }

    private var explanation: String {
        if !model.status.running { return "Nothing to show while localdns is off." }
        if model.status.recordNames { return "Nothing yet." }
        return "Websites are not counted now.\nThe list is never saved, and other programs on this Mac can read it."
    }

    static func columns(_ sheet: Sheet) -> [Column] {
        let counts = [Column(title: "Queries", width: 75), Column(title: "From memory", width: 95),
                      Column(title: "Blocked", width: 65), Column(title: "Sent out", width: 70)]
        switch sheet {
        case .websites: return [Column(title: "Website", width: 250)] + counts
        case .names: return [Column(title: "Name", width: 215), Column(title: "Kind", width: 125)] + counts
        case .kinds: return [Column(title: "Kind", width: 250), counts[0], counts[3]]
        }
    }

    static func rows(_ activity: Activity, _ sheet: Sheet, _ filter: String) -> [[Cell]] {
        let all: [[Cell]]
        switch sheet {
        case .websites:
            all = activity.sites.map {
                [.text($0.site), .number($0.questions), .number($0.fromMemory), .number($0.blocked), .number($0.sent)]
            }
        case .names:
            all = activity.sites.flatMap(\.names).map {
                [.text($0.name), .text($0.kind), .number($0.questions), .number($0.fromMemory), .number($0.blocked), .number($0.sent)]
            }
        case .kinds:
            all = activity.kinds.map { [.text($0.kind), .number($0.questions), .number($0.sent)] }
        }
        let wanted = filter.trimmingCharacters(in: .whitespaces)
        if wanted.isEmpty { return all }
        return all.filter { row in
            row.contains { if case .text(let text) = $0 { return text.localizedCaseInsensitiveContains(wanted) } else { return false } }
        }
    }
}

struct Column: Equatable {
    var title: String
    var width: CGFloat
}

enum Cell: Equatable {
    case text(String)
    case number(Int)

    var shown: String {
        switch self {
        case .text(let text): return text
        case .number(let number): return number.formatted()
        }
    }

    /// For other programs, so without separators in numbers.
    var copied: String {
        switch self {
        case .text(let text): return text
        case .number(let number): return String(number)
        }
    }
}

/// Sorts by one column. Rows that are equal there are sorted by their name.
func sorted(_ rows: [[Cell]], by column: Int, ascending: Bool) -> [[Cell]] {
    func order(_ a: Cell, _ b: Cell) -> ComparisonResult {
        switch (a, b) {
        case (.number(let x), .number(let y)): return x == y ? .orderedSame : (x < y ? .orderedAscending : .orderedDescending)
        default: return a.shown.localizedStandardCompare(b.shown)
        }
    }
    return rows.sorted { a, b in
        guard a.indices.contains(column), b.indices.contains(column) else { return false }
        let result = order(a[column], b[column])
        if result == .orderedSame { return order(a[0], b[0]) == .orderedAscending }
        return result == (ascending ? .orderedAscending : .orderedDescending)
    }
}

/// AppKit's table, because SwiftUI's has no lines between columns.
final class CopyableTable: NSTableView {
    var copiedText: () -> String = { "" }

    @objc func copy(_ sender: Any?) {
        guard !selectedRowIndexes.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(copiedText(), forType: .string)
    }
}

struct Spreadsheet: NSViewRepresentable {
    var columns: [Column]
    var rows: [[Cell]]

    @MainActor
    final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate {
        var columns: [Column] = []
        var unsorted: [[Cell]] = []
        var rows: [[Cell]] = []

        func show(_ new: Spreadsheet, in table: NSTableView) {
            if new.columns != columns {
                columns = new.columns
                table.tableColumns.forEach(table.removeTableColumn)
                for (index, column) in columns.enumerated() {
                    let added = NSTableColumn(identifier: .init(String(index)))
                    let isNumber = index > 0 && column.title != "Kind"
                    added.title = column.title
                    added.width = column.width
                    added.minWidth = 50
                    added.headerCell.alignment = isNumber ? .right : .left
                    added.resizingMask = index == 0 ? [.autoresizingMask, .userResizingMask] : .userResizingMask
                    added.sortDescriptorPrototype = NSSortDescriptor(key: String(index), ascending: !isNumber)
                    table.addTableColumn(added)
                }
                unsorted = new.rows
                rows = []
                let queries = columns.firstIndex { $0.title == "Queries" } ?? 0
                table.sortDescriptors = [NSSortDescriptor(key: String(queries), ascending: false)]
                sort(table)
                table.sizeLastColumnToFit()
            } else if new.rows != unsorted {
                unsorted = new.rows
                sort(table)
            }
        }

        private func sort(_ table: NSTableView) {
            let selected = table.selectedRowIndexes.filter(rows.indices.contains).map { rows[$0][0] }
            let by = table.sortDescriptors.first
            rows = sorted(unsorted, by: Int(by?.key ?? "") ?? 0, ascending: by?.ascending ?? true)
            table.reloadData()
            table.selectRowIndexes(IndexSet(rows.indices.filter { selected.contains(rows[$0][0]) }), byExtendingSelection: false)
        }

        func text(of indexes: IndexSet) -> String {
            let head = columns.map(\.title).joined(separator: "\t")
            return ([head] + indexes.filter(rows.indices.contains).map { rows[$0].map(\.copied).joined(separator: "\t") }).joined(separator: "\n")
        }

        func numberOfRows(in tableView: NSTableView) -> Int { rows.count }

        func tableView(_ tableView: NSTableView, sortDescriptorsDidChange old: [NSSortDescriptor]) { sort(tableView) }

        func tableView(_ tableView: NSTableView, viewFor column: NSTableColumn?, row: Int) -> NSView? {
            guard let column, let index = Int(column.identifier.rawValue), rows.indices.contains(row), rows[row].indices.contains(index) else { return nil }
            let cell = tableView.makeView(withIdentifier: column.identifier, owner: nil) as? NSTableCellView ?? {
                let new = NSTableCellView()
                let label = NSTextField(labelWithString: "")
                label.lineBreakMode = .byTruncatingMiddle
                label.translatesAutoresizingMaskIntoConstraints = false
                new.identifier = column.identifier
                new.addSubview(label)
                new.textField = label
                NSLayoutConstraint.activate([
                    label.leadingAnchor.constraint(equalTo: new.leadingAnchor, constant: 2),
                    label.trailingAnchor.constraint(equalTo: new.trailingAnchor, constant: -2),
                    label.centerYAnchor.constraint(equalTo: new.centerYAnchor),
                ])
                return new
            }()
            let value = rows[row][index]
            cell.textField?.stringValue = value.shown
            cell.toolTip = value.shown
            if case .number = value {
                cell.textField?.alignment = .right
                cell.textField?.font = .monospacedDigitSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
            } else {
                cell.textField?.alignment = .left
                cell.textField?.font = .systemFont(ofSize: NSFont.systemFontSize)
            }
            return cell
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSScrollView {
        let table = CopyableTable()
        let coordinator = context.coordinator
        table.style = .plain
        table.gridStyleMask = [.solidVerticalGridLineMask, .solidHorizontalGridLineMask]
        table.usesAlternatingRowBackgroundColors = true
        table.allowsMultipleSelection = true
        table.allowsColumnReordering = false
        table.columnAutoresizingStyle = .firstColumnOnlyAutoresizingStyle
        table.rowHeight = 22
        table.dataSource = coordinator
        table.delegate = coordinator
        table.copiedText = { [weak table, weak coordinator] in
            guard let table, let coordinator else { return "" }
            return coordinator.text(of: table.selectedRowIndexes)
        }
        let scroll = NSScrollView()
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        scroll.borderType = .lineBorder
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        if let table = scroll.documentView as? NSTableView { context.coordinator.show(self, in: table) }
    }
}

// MARK: - Start

/// One line of the dropdown: a light with a text, or a switch. Drawn here,
/// because menus only offer check marks and turn system switches gray.
final class MenuRow: NSView {
    private let title: String
    private let light: NSColor?
    let on: Bool
    private let enabled: Bool
    private let action: () -> Void

    init(light: NSColor, title: String) {
        (self.title, self.light, on, enabled, action) = (title, light, false, false, {})
        super.init(frame: NSRect(x: 0, y: 0, width: 250, height: 28))
        setAccessibilityElement(true)
        setAccessibilityRole(.staticText)
        setAccessibilityValue(title)
    }

    init(title: String, on: Bool, enabled: Bool, action: @escaping () -> Void) {
        (self.title, light, self.on, self.enabled, self.action) = (title, nil, on, enabled, action)
        super.init(frame: NSRect(x: 0, y: 0, width: 250, height: 28))
        setAccessibilityElement(true)
        setAccessibilityRole(.checkBox)
        setAccessibilityLabel(title)
        setAccessibilityValue(on ? 1 : 0)
        setAccessibilityEnabled(enabled)
    }

    required init?(coder: NSCoder) { nil }

    override func draw(_ dirtyRect: NSRect) {
        let middle = bounds.midY
        var left: CGFloat = 14
        if let light {
            light.setFill()
            NSBezierPath(ovalIn: NSRect(x: left, y: middle - 5, width: 10, height: 10)).fill()
            left += 18
        }
        let font = light == nil ? NSFont.menuFont(ofSize: 0) : NSFont.boldSystemFont(ofSize: NSFont.systemFontSize)
        let color: NSColor = enabled || light != nil ? .labelColor : .disabledControlTextColor
        let text = NSAttributedString(string: title, attributes: [.font: font, .foregroundColor: color])
        text.draw(at: NSPoint(x: left, y: middle - text.size().height / 2))
        guard light == nil else { return }

        let track = NSRect(x: bounds.maxX - 14 - 32, y: middle - 9, width: 32, height: 18)
        (on ? NSColor.systemGreen : NSColor.systemGray).withAlphaComponent(enabled ? (on ? 1 : 0.5) : 0.25).setFill()
        NSBezierPath(roundedRect: track, xRadius: 9, yRadius: 9).fill()
        NSColor.white.setFill()
        NSBezierPath(ovalIn: NSRect(x: on ? track.maxX - 16 : track.minX + 2, y: track.minY + 2, width: 14, height: 14)).fill()
    }

    override func mouseUp(with event: NSEvent) { _ = accessibilityPerformPress() }

    override func accessibilityPerformPress() -> Bool {
        guard enabled else { return false }
        enclosingMenuItem?.menu?.cancelTracking() // the password prompt needs the menu gone
        action()
        return true
    }
}

// MARK: - Updates

/// A newer version, as GitHub describes it.
struct Update {
    static let latest = URL(string: "https://api.github.com/repos/bithubakkount/dns/releases/latest")!
    private static let downloads = "https://github.com/bithubakkount/dns/releases/download/"

    var version: String
    var package: URL
    var sha256: String

    private struct Release: Decodable {
        struct Asset: Decodable {
            var name: String
            var browserDownloadUrl: String
            var digest: String?
        }
        var tagName: String
        var assets: [Asset]
    }

    /// Returns nil if the latest release is not newer than current.
    static func parse(_ data: Data, current: String) throws -> Update? {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let release = try decoder.decode(Release.self, from: data)
        let version = release.tagName.hasPrefix("v") ? String(release.tagName.dropFirst()) : release.tagName
        guard version.compare(current, options: .numeric) == .orderedDescending else { return nil }
        guard let asset = release.assets.first(where: { $0.name == "localdns.pkg" }), asset.browserDownloadUrl.hasPrefix(downloads),
              let url = URL(string: asset.browserDownloadUrl), let digest = asset.digest, digest.hasPrefix("sha256:") else {
            throw Failure(message: "Version \(version) has no installer that can be checked.")
        }
        return Update(version: version, package: url, sha256: String(digest.dropFirst("sha256:".count)))
    }

    static func check(current: String) async throws -> Update? {
        var request = URLRequest(url: latest, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        let (data, response) = try await URLSession.shared.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { return nil } // nothing published yet
        guard status == 200 else { throw Failure(message: "GitHub answered with error \(status). Try again later.") }
        return try parse(data, current: current)
    }

    /// Downloads the installer and returns it only if it is the published file.
    func download() async throws -> URL {
        let (file, response) = try await URLSession.shared.download(from: package)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw Failure(message: "The download failed. Try again later.") }
        let hash = SHA256.hash(data: try Data(contentsOf: file)).map { String(format: "%02x", $0) }.joined()
        guard hash == sha256 else { throw Failure(message: "The download is damaged, so it was not opened.") }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let target = folder.appendingPathComponent("localdns.pkg")
        try FileManager.default.moveItem(at: file, to: target)
        return target
    }
}

/// The menu bar icon and the window. Closing the window leaves the icon.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate, NSMenuItemValidation {
    let model = Model()
    private var updating = false
    private(set) var icon: NSStatusItem?
    private(set) var window: NSWindow?
    private var watching: Set<AnyCancellable> = []

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApplication.shared.appearance = model.appearance.look
        NSApplication.shared.mainMenu = mainMenu()

        let icon = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        let menu = NSMenu()
        menu.delegate = self
        menu.autoenablesItems = false
        icon.menu = menu
        self.icon = icon
        drawIcon(model.status)
        model.$status.sink { [weak self] in self?.drawIcon($0) }.store(in: &watching)
        model.onFailure = { [weak self] in self?.showWindow() }

        showWindow()
        Task {
            while true {
                await model.refresh()
                try? await Task.sleep(for: .seconds(window?.isVisible == true ? 5 : 10))
            }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    /// Opened again, from the Dock or the Applications folder.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        showWindow()
        return false
    }

    // MARK: The window

    @objc func showWindow() {
        if window == nil {
            let host = NSHostingController(rootView: ContentView(model: model))
            host.sizingOptions = [.preferredContentSize]
            let new = NSWindow(contentViewController: host)
            new.title = "localdns"
            new.styleMask = [.titled, .closable, .miniaturizable]
            new.isReleasedWhenClosed = false
            new.delegate = self
            new.center()
            window = new
        }
        NSApplication.shared.setActivationPolicy(.regular)
        window?.makeKeyAndOrderFront(nil)
        NSApplication.shared.activate(ignoringOtherApps: true)
        Task { await model.refresh() }
    }

    func windowWillClose(_ notification: Notification) {
        NSApplication.shared.setActivationPolicy(.accessory) // out of the Dock
    }

    /// The drawer must not open past the edge of the screen.
    func windowDidResize(_ notification: Notification) {
        guard let window, let screen = window.screen?.visibleFrame else { return }
        let past = window.frame.maxX - screen.maxX
        if past > 0 {
            window.setFrameOrigin(NSPoint(x: max(screen.minX, window.frame.minX - past), y: window.frame.minY))
        }
    }

    // MARK: The menu bar

    private func drawIcon(_ status: Status) {
        let on = status.running && status.inUse
        let image = NSImage(systemSymbolName: on ? "signpost.right.fill" : "signpost.right", accessibilityDescription: on ? "localdns is on" : "localdns is off")
        image?.isTemplate = true // black or white, whichever the menu bar needs
        icon?.button?.image = image
        icon?.button?.appearsDisabled = !on
        icon?.button?.toolTip = on ? "localdns is on" : "localdns is off"
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        let status = model.status
        let on = status.running && status.inUse
        let free = model.installed && model.working == nil
        menu.removeAllItems()
        func add(_ row: MenuRow, _ title: String) {
            let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            row.autoresizingMask = .width
            item.view = row
            menu.addItem(item)
        }
        func toggle(_ title: String, _ on: Bool, possible: Bool = true, _ change: @escaping (Bool) -> Void) {
            add(MenuRow(title: title, on: on, enabled: free && possible) { change(!on) }, title)
        }
        if let working = model.working {
            add(MenuRow(light: .systemYellow, title: working + "…"), "state")
        } else {
            add(MenuRow(light: on ? .systemGreen : .systemGray, title: on ? "localdns is on" : "localdns is off"), "state")
        }
        menu.addItem(.separator())
        toggle("Turn On", on, model.setRunning)
        toggle("Use Tor", status.tor, possible: model.hasTor, model.setTor)
        toggle("Use DNSSEC", status.dnssec, model.setChecking)
        toggle("Block Ads", status.blockAds, model.setBlocking)
        menu.addItem(.separator())
        let more = menu.addItem(withTitle: "More…", action: #selector(showWindow), keyEquivalent: "")
        more.target = self
        more.image = NSImage(systemSymbolName: "macwindow", accessibilityDescription: nil)
        let quit = menu.addItem(withTitle: "Quit App", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "")
        quit.toolTip = "Only removes this icon. localdns stays as it is."
        Task { await model.refresh() }
    }

    private func ask(_ title: String, _ text: String, buttons: [String] = ["OK"]) -> Bool {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = text
        buttons.forEach { alert.addButton(withTitle: $0) }
        return alert.runModal() == .alertFirstButtonReturn
    }

    @objc func checkForUpdates() {
        guard !updating else { return }
        updating = true
        let current = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
        Task {
            defer { updating = false }
            do {
                guard let update = try await Update.check(current: current) else {
                    _ = ask("localdns is up to date", "You have version \(current).")
                    return
                }
                guard ask("Version \(update.version) is available", "You have version \(current). The installer opens after the download.",
                          buttons: ["Download and Install", "Later"]) else { return }
                NSWorkspace.shared.open(try await update.download())
            } catch {
                _ = ask("Could not check for updates", (error as? Failure)?.message ?? error.localizedDescription)
            }
        }
    }

    @objc func uninstall() {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Remove localdns from this Mac?"
        alert.informativeText = "Your previous DNS servers are put back first. Then localdns, its settings and this app are removed."
        alert.addButton(withTitle: "Cancel") // first, so that Return does not uninstall
        alert.addButton(withTitle: "Uninstall").hasDestructiveAction = true
        if alert.runModal() == .alertSecondButtonReturn { model.uninstall() }
    }

    func validateMenuItem(_ item: NSMenuItem) -> Bool {
        switch item.action {
        case #selector(uninstall): return model.installed && model.working == nil
        case #selector(checkForUpdates): return !updating
        default: return true
        }
    }

    private func mainMenu() -> NSMenu {
        func menu(_ title: String, _ items: [(String, Selector, String)]) -> NSMenuItem {
            let menu = NSMenu(title: title)
            for (title, action, key) in items {
                if title == "-" { menu.addItem(.separator()) } else { menu.addItem(withTitle: title, action: action, keyEquivalent: key) }
            }
            let item = NSMenuItem()
            item.submenu = menu
            return item
        }
        let line = ("-", #selector(NSApplication.hide(_:)), "")
        let main = NSMenu()
        main.addItem(menu("localdns", [
            ("About localdns", #selector(NSApplication.orderFrontStandardAboutPanel(_:)), ""),
            ("Check for Updates…", #selector(checkForUpdates), ""),
            line,
            ("Hide localdns", #selector(NSApplication.hide(_:)), "h"),
            line,
            ("Uninstall localdns…", #selector(uninstall), ""),
            ("Quit localdns App", #selector(NSApplication.terminate(_:)), "q"),
        ]))
        main.addItem(menu("Edit", [
            ("Undo", Selector(("undo:")), "z"),
            ("Cut", #selector(NSText.cut(_:)), "x"),
            ("Copy", #selector(NSText.copy(_:)), "c"),
            ("Paste", #selector(NSText.paste(_:)), "v"),
            ("Select All", #selector(NSText.selectAll(_:)), "a"),
        ]))
        main.addItem(menu("Window", [
            ("Close", #selector(NSWindow.performClose(_:)), "w"),
            ("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"),
        ]))
        return main
    }

    // MARK: Test

    /// Uses the real window and menu, and changes nothing. CI runs it.
    func windowTest() async throws {
        func expect(_ ok: Bool, _ what: String) throws {
            guard ok else { throw Failure(message: "window test: " + what) }
        }
        func settle() async { try? await Task.sleep(for: .seconds(1.5)) }
        await settle()
        guard let window, let menu = icon?.menu else { throw Failure(message: "window test: no window or icon") }
        try expect(window.isVisible, "window not shown at start")
        try expect(icon?.isVisible == true && icon?.button?.image != nil, "no menu bar icon")
        menuNeedsUpdate(menu)
        let titles = menu.items.filter { !$0.isSeparatorItem }.map(\.title)
        try expect(titles == ["state", "Turn On", "Use Tor", "Use DNSSEC", "Block Ads", "More…", "Quit App"], "menu is \(titles)")
        let shown = menu.items.compactMap { $0.view as? MenuRow }.dropFirst().map(\.on)
        let status = model.status
        try expect(shown == [status.running && status.inUse, status.tor, status.dnssec, status.blockAds], "switches show \(shown)")
        let own = NSApplication.shared.mainMenu?.items.first?.submenu
        own?.update()
        for title in ["Check for Updates…", "Uninstall localdns…"] {
            guard let item = own?.items.first(where: { $0.title == title }), let action = item.action else { throw Failure(message: "window test: no \(title)") }
            try expect(item.isEnabled && NSApplication.shared.target(forAction: action) as? AppDelegate === self, "\(title) does nothing")
        }
        var pressed = 0
        _ = MenuRow(title: "x", on: false, enabled: true) { pressed += 1 }.accessibilityPerformPress()
        _ = MenuRow(title: "x", on: false, enabled: false) { pressed += 10 }.accessibilityPerformPress()
        try expect(pressed == 1, "switches do not react as they should")

        window.performClose(nil)
        await settle()
        try expect(!window.isVisible, "window did not close")
        try expect(NSApplication.shared.activationPolicy() == .accessory, "still in the Dock")
        try expect(icon?.isVisible == true, "icon went away with the window")
        menu.performActionForItem(at: menu.items.firstIndex { $0.title == "More…" }!)
        await settle()
        try expect(window.isVisible, "More… did not open the window")

        let narrow = window.frame.width
        window.setFrameOrigin(NSPoint(x: (window.screen?.visibleFrame.maxX ?? 2000) - narrow, y: window.frame.minY))
        model.drawer = true
        await settle()
        try expect(abs(window.frame.width - narrow - ContentView.drawerWidth) < 2, "drawer changed the width from \(narrow) to \(window.frame.width)")
        if let screen = window.screen?.visibleFrame, screen.width > window.frame.width {
            try expect(window.frame.maxX <= screen.maxX + 1, "drawer opened outside the screen")
        }
        model.drawer = false
        await settle()
        try expect(abs(window.frame.width - narrow) < 2, "drawer did not close")

        let before = model.appearance
        defer { model.appearance = before }
        for (choice, name) in [(Appearance.dark, NSAppearance.Name.darkAqua), (.light, .aqua)] {
            model.appearance = choice
            await settle()
            try expect(window.effectiveAppearance.bestMatch(from: [.aqua, .darkAqua]) == name, "\(choice.rawValue) did not apply")
        }
    }
}

/// The icon, drawn here so that the project needs no image files.
struct Icon: View {
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 185, style: .continuous)
                .fill(LinearGradient(colors: [Color(red: 0.13, green: 0.62, blue: 0.5), Color(red: 0.03, green: 0.33, blue: 0.3)],
                                     startPoint: .top, endPoint: .bottom))
                .frame(width: 824, height: 824)
            Image(systemName: "signpost.right.fill").font(.system(size: 460)).foregroundStyle(.white)
        }
        .frame(width: 1024, height: 1024)
    }
}

@MainActor
func savePicture(of view: some View, to path: String, look: NSAppearance? = nil) throws {
    let host = NSHostingView(rootView: view)
    let window = NSWindow(contentRect: .init(origin: .zero, size: host.fittingSize), styleMask: [.titled], backing: .buffered, defer: false)
    window.appearance = look
    window.contentView = host
    host.layoutSubtreeIfNeeded()
    RunLoop.main.run(until: Date().addingTimeInterval(0.5))
    guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { throw Failure(message: "no bitmap") }
    host.cacheDisplay(in: host.bounds, to: bitmap)
    guard let png = bitmap.representation(using: .png, properties: [:]) else { throw Failure(message: "no PNG") }
    try png.write(to: URL(fileURLWithPath: path))
}

/// Checks that need no window and change nothing. CI runs them.
func selfTest() throws {
    for text in ["plain", "two words", "it's", "$(touch /tmp/x)`id`;&|\"\\", "a\nb", "-e", ""] {
        let echoed = try run("/bin/sh", ["-c", "printf %s " + shellQuoted(text)])
        guard String(decoding: echoed, as: UTF8.self) == text else { throw Failure(message: "quoting changed: \(text)") }
    }
    guard shellCommand([["tor", "on"], ["restart"]]) == "'\(tool)' 'tor' 'on' && '\(tool)' 'restart'" else {
        throw Failure(message: "wrong command")
    }
    let rows: [[Cell]] = [[.text("b"), .number(9)], [.text("a"), .number(9)], [.text("c"), .number(10)]]
    func names(_ rows: [[Cell]]) -> String { rows.map { $0[0].shown }.joined() }
    guard names(sorted(rows, by: 1, ascending: false)) == "cab", names(sorted(rows, by: 1, ascending: true)) == "abc",
          names(sorted(rows, by: 0, ascending: false)) == "cba" else { throw Failure(message: "wrong order") }
    func release(_ tag: String, _ url: String, _ digest: String) -> Data {
        Data("{\"tag_name\":\"\(tag)\",\"assets\":[{\"name\":\"localdns.pkg\",\"browser_download_url\":\"\(url)\",\"digest\":\(digest)}]}".utf8)
    }
    let real = "https://github.com/bithubakkount/dns/releases/download/v0.10.0/localdns.pkg"
    guard try Update.parse(release("v0.10.0", real, "\"sha256:ab\""), current: "0.9.0")?.sha256 == "ab",
          try Update.parse(release("v0.10.0", real, "\"sha256:ab\""), current: "0.10.0") == nil,
          try Update.parse(release("v0.9.0", real, "\"sha256:ab\""), current: "0.10.0") == nil,
          (try? Update.parse(release("v0.10.0", real, "null"), current: "0.9.0")) == nil,
          (try? Update.parse(release("v0.10.0", "https://example.com/localdns.pkg", "\"sha256:ab\""), current: "0.9.0")) == nil
    else { throw Failure(message: "wrong update") }
    do {
        _ = try run("/bin/sh", ["-c", "echo reason >&2; exit 3"])
        throw Failure(message: "a failing command counted as success")
    } catch let failure as Failure where failure.message == "reason" {}
}

@main
enum Main {
    @MainActor static func main() {
        let arguments = CommandLine.arguments
        do {
            switch arguments.dropFirst().first {
            case "--self-test":
                try selfTest()
                print("self-test OK")
            case "--status": // shows that the app understands the installed command
                let status = try Status.parse(run(tool, ["status", "--json"]))
                print("running=\(status.running) in_use=\(status.inUse) tor=\(status.tor) block_ads=\(status.blockAds) tor_included=\(status.torIncluded) tor_installed=\(status.torInstalled) lists=\(status.blockLists.count) remember=\(status.rememberSeconds) queries=\(status.stats?.queries ?? -1) sent=\(status.stats?.sent ?? -1) sites=\(status.activity?.sites.count ?? -1) memory=\(status.stats?.usage.memoryBytes ?? -1)")
            case "--test-update": // as if this version was installed; downloads, but installs nothing
                Task {
                    do {
                        guard let update = try await Update.check(current: arguments[2]) else { throw Failure(message: "no update") }
                        print("version \(update.version) is at \(try await update.download().path)")
                        exit(0)
                    } catch {
                        print((error as? Failure)?.message ?? "\(error)")
                        exit(1)
                    }
                }
                RunLoop.main.run()
            case "--icon":
                NSApplication.shared.setActivationPolicy(.prohibited)
                try savePicture(of: Icon(), to: arguments[2])
            case "--picture": // the window with sample data
                NSApplication.shared.setActivationPolicy(.prohibited)
                let model = Model()
                model.status = Status(
                    version: "0.0.0", running: true, inUse: true, tor: true, torReady: true, blockAds: true,
                    blockLists: ["https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "https://example.com/more.txt"],
                    rememberSeconds: 3600, recordNames: true,
                    stats: Stats(
                        uptimeSeconds: 40_000,
                        usage: Usage(memoryBytes: 41_000_000, cpuPercent: 0.07, diskBytes: 3_400_000, receivedBytes: 9_100_000, sentBytes: 1_300_000,
                                     answersInMemory: 2210, memoryAnswerMs: 0.09, lookupDirect: LookupTime(ms: 21, count: 640), lookupTor: LookupTime(ms: 310, count: 564)),
                        since: 1_798_600_000, queries: 9812, sent: 1204,
                        answers: Answers(fromMemory: 7340, asked: 1015, blocked: 1302, local: 143, failed: 12),
                        blockLists: [
                            ListStats(source: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", domains: 85524),
                            ListStats(source: "https://example.com/more.txt", domains: 0, error: "HTTP 404"),
                        ]),
                    activity: Activity(
                        sites: [
                            SiteActivity(site: "example.com", questions: 3120, fromMemory: 2900, blocked: 0, sent: 210, names: [
                                NameActivity(name: "www.example.com", kind: "Websites and other", questions: 2100, fromMemory: 2010, blocked: 0, sent: 90),
                                NameActivity(name: "images.example.com", kind: "Images", questions: 1020, fromMemory: 890, blocked: 0, sent: 120),
                            ]),
                            SiteActivity(site: "example.net", questions: 1204, fromMemory: 0, blocked: 1204, sent: 0, names: [
                                NameActivity(name: "ads.example.net", kind: "Ads and trackers", questions: 1204, fromMemory: 0, blocked: 1204, sent: 0),
                            ]),
                            SiteActivity(site: "example.org", questions: 640, fromMemory: 611, blocked: 0, sent: 31, names: []),
                            SiteActivity(site: "a-website-with-a-rather-long-name.example", questions: 87, fromMemory: 60, blocked: 2, sent: 25, names: []),
                        ],
                        kinds: [
                            KindActivity(kind: "Websites and other", questions: 5200, sent: 800),
                            KindActivity(kind: "Ads and trackers", questions: 1302, sent: 0),
                            KindActivity(kind: "Images", questions: 940, sent: 120),
                            KindActivity(kind: "Fonts", questions: 410, sent: 12),
                        ]))
                if arguments.count > 3 { model.tab = Tab(rawValue: arguments[3]) ?? .settings }
                model.drawer = arguments.contains("drawer")
                if arguments.contains("names") { model.sheet = .names }
                try savePicture(of: ContentView(model: model).background(Color(nsColor: .windowBackgroundColor)), to: arguments[2],
                                look: (arguments.contains("dark") ? Appearance.dark : .light).look)
            default:
                let app = NSApplication.shared
                let delegate = AppDelegate()
                app.delegate = delegate // does not keep it, but this function never returns
                if arguments.contains("--window-test") {
                    Task {
                        do {
                            try await delegate.windowTest()
                            print("window test OK")
                            exit(0)
                        } catch {
                            print((error as? Failure)?.message ?? "\(error)")
                            exit(1)
                        }
                    }
                }
                withExtendedLifetime(delegate) { app.run() }
            }
        } catch {
            FileHandle.standardError.write(Data("\((error as? Failure)?.message ?? "\(error)")\n".utf8))
            exit(1)
        }
    }
}
