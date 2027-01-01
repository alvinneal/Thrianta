// Runs the Linux VM that the sandbox lives in on a Mac, with Apple's Virtualization
// framework. Nothing of the agent runs on the Mac itself.
//
// What the VM gets, and nothing else: a kernel and a system of ours, the project (both
// read-only), a disk for what the sandboxes keep, and a console. The network is off unless `--network` is given.
//
// With `--channel` there is one more line, to `thrianta-sandbox channel` in the VM: what comes in on
// standard input and starts with `{` goes there, and its answers are the standard output. The console
// is the standard error then. It is a pipe of whoever started this, so nobody else can use it, and in
// the VM it is a device that only root can open.
//
// `apply` is a second share that is empty at first. Only this program can fill it, when it
// reads `apply on` from its standard input: from whoever started it, never from the VM.

import Foundation
import Virtualization

func fail(_ why: String) -> Never {
    FileHandle.standardError.write(Data("thrianta-vm: \(why)\n".utf8))
    exit(1)
}

struct Options {
    var kernel = "", system = "", project = "", disk: String?
    var cpus = 4, memoryMB = 4096, network = false, channel = false, arguments = ""

    init(_ words: [String]) {
        var words = words[...]
        while let name = words.popFirst() {
            if name == "--network" { network = true; continue }
            if name == "--channel" { channel = true; continue }
            guard let value = words.popFirst() else { fail("\(name) needs a value") }
            switch name {
            case "--kernel": kernel = value
            case "--system": system = value
            case "--project": project = value
            case "--disk": disk = value
            case "--append": arguments = value
            case "--cpus": cpus = number(name, value)
            case "--memory-mb": memoryMB = number(name, value)
            default: fail("unknown option \(name)")
            }
        }
        if kernel.isEmpty || system.isEmpty || project.isEmpty {
            fail("--kernel, --system and --project are needed")
        }
    }

    private func number(_ name: String, _ value: String) -> Int {
        guard let n = Int(value), n > 0, n <= 1 << 20 else { fail("\(name): not a number: \(value)") }
        return n
    }
}

/// The directory itself, not a link to it: a link could be pointed elsewhere later.
func directory(_ path: String, readOnly: Bool) -> VZSharedDirectory {
    guard let real = realpath(path, nil) else { fail("no such directory: \(path)") }
    defer { free(real) }
    let url = URL(fileURLWithPath: String(cString: real), isDirectory: true)
    var isDirectory: ObjCBool = false
    guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory), isDirectory.boolValue
    else { fail("not a directory: \(path)") }
    return VZSharedDirectory(url: url, readOnly: readOnly)
}

func share(_ tag: String, _ directory: VZSharedDirectory?) -> VZVirtioFileSystemDeviceConfiguration {
    let device = VZVirtioFileSystemDeviceConfiguration(tag: tag)
    device.share = directory.map { VZSingleDirectoryShare(directory: $0) }
    return device
}

func image(_ path: String, readOnly: Bool) throws -> VZStorageDeviceConfiguration {
    let file = try VZDiskImageStorageDeviceAttachment(url: URL(fileURLWithPath: path), readOnly: readOnly)
    return VZVirtioBlockDeviceConfiguration(attachment: file)
}

/// What the Mac says to the VM.
let toChannel = Pipe()

func configuration(_ o: Options) throws -> VZVirtualMachineConfiguration {
    let c = VZVirtualMachineConfiguration()
    let loader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: o.kernel))
    loader.commandLine = "console=hvc0 root=/dev/vda ro " + o.arguments
    c.bootLoader = loader
    c.cpuCount = min(o.cpus, VZVirtualMachineConfiguration.maximumAllowedCPUCount)
    c.memorySize = UInt64(o.memoryMB) << 20

    // The console only shows. Standard input is for the Mac side.
    let console = VZVirtioConsoleDeviceSerialPortConfiguration()
    console.attachment = VZFileHandleSerialPortAttachment(
        fileHandleForReading: nil, fileHandleForWriting: o.channel ? .standardError : .standardOutput)
    c.serialPorts = [console]
    if o.channel {
        let port = VZVirtioConsolePortConfiguration()
        port.name = "thrianta"
        port.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: toChannel.fileHandleForReading, fileHandleForWriting: .standardOutput)
        let device = VZVirtioConsoleDeviceConfiguration()
        device.ports[0] = port
        c.consoleDevices = [device]
    }
    c.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    c.directorySharingDevices = [
        share("project", directory(o.project, readOnly: true)), share("apply", nil),
    ]
    c.storageDevices = [try image(o.system, readOnly: true)]
    if let disk = o.disk { c.storageDevices.append(try image(disk, readOnly: false)) }
    if o.network {
        let card = VZVirtioNetworkDeviceConfiguration()
        card.attachment = VZNATNetworkDeviceAttachment()
        c.networkDevices = [card]
    }
    try c.validate()
    return c
}

final class Machine: NSObject, VZVirtualMachineDelegate {
    let vm: VZVirtualMachine
    let project: String
    let channel: Bool

    init(_ o: Options) throws {
        vm = VZVirtualMachine(configuration: try configuration(o))
        project = o.project
        channel = o.channel
        super.init()
        vm.delegate = self
    }

    func start() {
        vm.start { if case .failure(let e) = $0 { fail("the VM did not start: \(e.localizedDescription)") } }
        Thread.detachNewThread { [self] in
            while let line = readLine() {
                if channel, line.hasPrefix("{") {
                    // Here and not in the main thread: it waits while the VM does not read.
                    try? toChannel.fileHandleForWriting.write(contentsOf: Data((line + "\n").utf8))
                } else {
                    DispatchQueue.main.async { self.command(line) }
                }
            }
            // Whoever started this is gone, and nobody could answer or stop it any more.
            DispatchQueue.main.async { self.stop() }
        }
    }

    func command(_ line: String) {
        switch line {
        case "apply on": setApply(directory(project, readOnly: false))
        case "apply off": setApply(nil)
        case "stop": stop()
        default: FileHandle.standardError.write(Data("thrianta-vm: unknown command\n".utf8))
        }
    }

    func setApply(_ to: VZSharedDirectory?) {
        for case let device as VZVirtioFileSystemDevice in vm.directorySharingDevices where device.tag == "apply" {
            device.share = to.map { VZSingleDirectoryShare(directory: $0) }
        }
        FileHandle.standardError.write(Data("apply \(to == nil ? "off" : "on")\n".utf8))
    }

    func stop() {
        guard vm.canStop else { exit(vm.state == .stopped ? 0 : 1) }
        vm.stop { exit($0 == nil ? 0 : 1) }
    }

    func guestDidStop(_ vm: VZVirtualMachine) { exit(0) }
    func virtualMachine(_ vm: VZVirtualMachine, didStopWithError e: Error) {
        fail("the VM stopped: \(e.localizedDescription)")
    }
}

guard VZVirtualMachine.isSupported else { fail("this Mac cannot run virtual machines") }
do {
    let machine = try Machine(Options(Array(CommandLine.arguments.dropFirst())))
    machine.start()
    withExtendedLifetime(machine) { RunLoop.main.run() }
} catch { fail(error.localizedDescription) }
