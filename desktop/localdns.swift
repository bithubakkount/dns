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

struct Stats: Decodable {
    var queries: Int
    var hitRatePercent: Double
    var blocked: Int
    var blockedDomains: Int
    var tor: Bool
    var blockLists: [ListStats]
}

struct Status: Decodable {
    var version = ""
    var running = false
    var inUse = false
    var tor = false
    var torReady = false
    var blockAds = false
    var blockLists: [String] = []
    var stats: Stats?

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

@MainActor
final class Model: ObservableObject {
    @Published var status = Status()
    @Published var installed = true
    @Published var working: String?
    @Published var problem: String?
    // Kept here and not as @State in the view, because @State needs all of Xcode
    // to build and not just the command line tools.
    @Published var newList = ""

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
        .frame(width: 400)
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
        Divider()
        row("Send lookups through Tor", "Hides your address from the DNS provider. Slower.",
            model.status.tor, model.setTor)
        row("Block ads and trackers", blockingDetail, model.status.blockAds, model.setBlocking)
        lists
        if let problem = model.problem {
            Text(problem).font(.callout).foregroundStyle(.red).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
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
        return "\(stats.queries.formatted()) lookups, \(Int(stats.hitRatePercent.rounded()))% from memory"
    }

    private var blockingDetail: String {
        guard model.status.blockAds, let stats = model.status.stats else { return "Uses the lists below." }
        return "\(stats.blocked.formatted()) blocked so far."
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
                print("running=\(status.running) in_use=\(status.inUse) tor=\(status.tor) block_ads=\(status.blockAds) lists=\(status.blockLists.count) queries=\(status.stats?.queries ?? -1)")
            case "--icon":
                NSApplication.shared.setActivationPolicy(.prohibited)
                try savePicture(of: Icon(), to: arguments[2])
            case "--picture": // the window with sample data
                NSApplication.shared.setActivationPolicy(.prohibited)
                let model = Model()
                model.status = Status(
                    version: "0.0.0", running: true, inUse: true, tor: true, torReady: true, blockAds: true,
                    blockLists: ["https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "https://example.com/more.txt"],
                    stats: Stats(queries: 12480, hitRatePercent: 71.4, blocked: 932, blockedDomains: 85524, tor: true, blockLists: [
                        ListStats(source: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", domains: 85524),
                        ListStats(source: "https://example.com/more.txt", domains: 0, error: "HTTP 404"),
                    ]))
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
