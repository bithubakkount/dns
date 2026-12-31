// The localdns desktop app: a small window over the localdns command.
//
// The app itself has no special rights. Changes run the installed command as
// root, and macOS asks for a password each time.

import AppKit
import SwiftUI

/// The installed command. Only root can replace it, so it is safe to run as root.
let tool = "/Library/PrivilegedHelperTools/localdns"

// MARK: - Talking to the command

struct ListStats: Decodable {
    var source: String
    var domains: Int
    var error: String?
}

/// How the questions were answered. Together they are all questions.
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

func isTorInstalled() -> Bool {
    guard let brew else { return false }
    return FileManager.default.isExecutableFile(atPath: (brew as NSString).deletingLastPathComponent + "/tor")
}

// MARK: - State

enum Tab: String, CaseIterable {
    case settings = "Settings"
    case activity = "Activity"
    case usage = "Usage"
}

@MainActor
final class Model: ObservableObject {
    @Published var status = Status()
    @Published var installed = true
    @Published var working: String?
    @Published var problem: String?
    // Kept here and not as @State in the view, because @State needs all of Xcode
    // to build and not just the command line tools.
    @Published var newList = ""
    @Published var tab = Tab.settings
    @Published var askedToForget = false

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

    func perform(_ what: String, _ commands: [[String]], startTorFirst: Bool = false) {
        guard working == nil else { return }
        working = what
        problem = nil
        Task {
            do {
                if startTorFirst { try await startTor() }
                _ = try await Task.detached { try runAsRoot(commands) }.value
            } catch let failure as Failure {
                problem = failure.message
            } catch {
                problem = error.localizedDescription
            }
            working = nil
            await refresh()
        }
    }

    /// Tor belongs to the user, not to root, so this needs no password.
    private func startTor() async throws {
        if status.torReady { return }
        guard let brew, isTorInstalled() else {
            throw Failure(message: "Tor is not installed. Paste this into Terminal, then try again:\nbrew install tor")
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

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if model.installed { controls } else { notInstalled }
        }
        .padding(20)
        .frame(width: 460)
        .fixedSize(horizontal: false, vertical: true)
    }

    private var notInstalled: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("localdns is not installed").font(.headline)
            Text("In the project folder, run:")
            Text("sh scripts/install-macos.sh").font(.body.monospaced()).textSelection(.enabled)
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
        Picker("View", selection: $model.tab) {
            ForEach(Tab.allCases, id: \.self) { Text($0.rawValue).tag($0) }
        }
        .pickerStyle(.segmented).labelsHidden()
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
        row("Send lookups through Tor", "Hides your address from the DNS provider. Slower.",
            model.status.tor, model.setTor)
        row("Block ads and trackers", blockingDetail, model.status.blockAds, model.setBlocking)
        row("Check signatures here (DNSSEC)", "Not even the DNS provider can change signed domains. More requests.",
            model.status.dnssec, model.setChecking)
        lists
        Divider()
        memory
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
        return "\(stats.queries.formatted()) questions, \(stats.sent.formatted()) requests sent out"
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
                line("Uploaded", bytes(stats.usage.sentBytes), "Questions")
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
            Text("Questions from this Mac since \(Date(timeIntervalSince1970: stats.since).formatted(date: .abbreviated, time: .shortened))")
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
                line("All questions", stats.queries, of: 0).bold()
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

    @ViewBuilder private var names: some View {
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
        if let activity = model.status.activity {
            if activity.sites.isEmpty {
                Text("Nothing yet.").font(.callout).foregroundStyle(.secondary)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        heading("Kind, guessed from the name")
                        ForEach(activity.kinds, id: \.kind) { entry($0.kind, $0.questions, $0.sent) }
                        heading("Website").padding(.top, 8)
                        ForEach(activity.sites, id: \.site) { site in
                            DisclosureGroup {
                                ForEach(site.names, id: \.name) { name in
                                    entry(name.name, name.questions, name.sent, note: name.blocked > 0 ? "Blocked" : name.kind)
                                }
                            } label: {
                                entry(site.site, site.questions, site.sent)
                            }
                        }
                    }
                    .padding(.trailing, 14)
                }
                .frame(height: 260)
            }
        }
    }

    private func heading(_ title: String) -> some View {
        HStack {
            Text(title)
            Spacer()
            Text("Questions").frame(width: 70, alignment: .trailing)
            Text("Sent out").frame(width: 60, alignment: .trailing)
        }
        .font(.caption.bold()).foregroundStyle(.secondary)
    }

    private func entry(_ title: String, _ questions: Int, _ sent: Int, note: String? = nil) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 0) {
                Text(title).lineLimit(1).truncationMode(.middle).help(title)
                if let note { Text(note).font(.caption).foregroundStyle(.secondary) }
            }
            Spacer()
            Text(questions.formatted()).monospacedDigit().frame(width: 70, alignment: .trailing)
            Text(sent.formatted()).monospacedDigit().frame(width: 60, alignment: .trailing)
        }
    }
}

// MARK: - Start

struct DesktopApp: App {
    @StateObject private var model = Model()

    var body: some Scene {
        Window("localdns", id: "main") {
            ContentView(model: model).task {
                while !Task.isCancelled {
                    await model.refresh()
                    try? await Task.sleep(for: .seconds(5))
                }
            }
        }
        .windowResizability(.contentSize)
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
func savePicture(of view: some View, to path: String) throws {
    let host = NSHostingView(rootView: view)
    let window = NSWindow(contentRect: .init(origin: .zero, size: host.fittingSize), styleMask: [.titled], backing: .buffered, defer: false)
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
                print("running=\(status.running) in_use=\(status.inUse) tor=\(status.tor) block_ads=\(status.blockAds) lists=\(status.blockLists.count) remember=\(status.rememberSeconds) queries=\(status.stats?.queries ?? -1) sent=\(status.stats?.sent ?? -1) sites=\(status.activity?.sites.count ?? -1) memory=\(status.stats?.usage.memoryBytes ?? -1)")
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
                            SiteActivity(site: "example.com", questions: 3120, fromMemory: 2900, blocked: 0, sent: 210, names: []),
                            SiteActivity(site: "example.net", questions: 1204, fromMemory: 0, blocked: 1204, sent: 0, names: []),
                        ],
                        kinds: [
                            KindActivity(kind: "Websites and other", questions: 5200, sent: 800),
                            KindActivity(kind: "Ads and trackers", questions: 1302, sent: 0),
                            KindActivity(kind: "Images", questions: 940, sent: 120),
                            KindActivity(kind: "Fonts", questions: 410, sent: 12),
                        ]))
                if arguments.count > 3 { model.tab = Tab(rawValue: arguments[3]) ?? .settings }
                try savePicture(of: ContentView(model: model).background(Color(nsColor: .windowBackgroundColor)), to: arguments[2])
            default:
                DesktopApp.main()
            }
        } catch {
            FileHandle.standardError.write(Data("\((error as? Failure)?.message ?? "\(error)")\n".utf8))
            exit(1)
        }
    }
}
