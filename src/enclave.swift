// 日志私钥：由本机安全芯片加密后存盘，解开要设备主人认证（指纹或登录密码），换一台机器解不开。
// 用法：enclave.swift create <目录> [no-owner]   建密钥，写 public.pem 与 private.json；no-owner 只给测试用
//       enclave.swift open <目录>                认证一次，把所有日志解开，每行一条 JSON 写到标准输出
import CryptoKit
import Foundation
import LocalAuthentication
import Security

struct Wrapped: Codable {
  let enclave: Data
  let oneTime: Data
  let box: Data
}

func fail(_ message: String) -> Never {
  FileHandle.standardError.write("readGator：\(message)\n".data(using: .utf8)!)
  exit(1)
}

func symmetricKey(_ shared: SharedSecret, _ info: String) -> SymmetricKey {
  shared.hkdfDerivedSymmetricKey(
    using: SHA256.self, salt: Data(), sharedInfo: Data(info.utf8), outputByteCount: 32)
}

func create(_ directory: URL, needsOwner: Bool) throws {
  let publicFile = directory.appending(path: "public.pem")
  let privateFile = directory.appending(path: "private.json")
  // 换掉密钥，以前的日志就再也解不开了
  if FileManager.default.fileExists(atPath: privateFile.path) { fail("密钥已经建过：\(privateFile.path)") }
  var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
  if needsOwner { flags.insert(.userPresence) }
  guard let access = SecAccessControlCreateWithFlags(
    nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, nil)
  else { fail("建不了访问控制") }
  let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
  let oneTime = P256.KeyAgreement.PrivateKey()
  let logKey = P256.KeyAgreement.PrivateKey()
  let shared = try oneTime.sharedSecretFromKeyAgreement(with: enclave.publicKey)
  let box = try AES.GCM.seal(logKey.rawRepresentation, using: symmetricKey(shared, "readgator-key"))
  let wrapped = Wrapped(
    enclave: enclave.dataRepresentation, oneTime: oneTime.publicKey.x963Representation, box: box.combined!)
  try FileManager.default.createDirectory(
    at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
  try JSONEncoder().encode(wrapped).write(to: privateFile, options: .withoutOverwriting)
  try Data(logKey.publicKey.pemRepresentation.utf8).write(to: publicFile)
}

func open(_ directory: URL) throws {
  let wrapped = try JSONDecoder().decode(
    Wrapped.self, from: Data(contentsOf: directory.appending(path: "private.json")))
  let context = LAContext()
  context.localizedReason = "解开 readGator 的读取日志"
  let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(
    dataRepresentation: wrapped.enclave, authenticationContext: context)
  let shared = try enclave.sharedSecretFromKeyAgreement(
    with: P256.KeyAgreement.PublicKey(x963Representation: wrapped.oneTime))
  let logKey = try P256.KeyAgreement.PrivateKey(
    rawRepresentation: AES.GCM.open(.init(combined: wrapped.box), using: symmetricKey(shared, "readgator-key")))
  let keyLength = logKey.publicKey.derRepresentation.count
  let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
  var broken = 0
  for name in names.filter({ $0.hasPrefix("reads-") && $0.hasSuffix(".log") }).sorted() {
    let text = try String(contentsOf: directory.appending(path: name), encoding: .utf8)
    for line in text.split(separator: "\n") {
      do {
        guard let data = Data(base64Encoded: String(line)), data.count > keyLength else {
          throw CocoaError(.coderInvalidValue)
        }
        let oneTime = try P256.KeyAgreement.PublicKey(derRepresentation: data.prefix(keyLength))
        let key = symmetricKey(try logKey.sharedSecretFromKeyAgreement(with: oneTime), "readgator-log")
        let record = try AES.GCM.open(.init(combined: data.dropFirst(keyLength)), using: key)
        FileHandle.standardOutput.write(record + Data("\n".utf8))
      } catch { broken += 1 }
    }
  }
  if broken > 0 { fail("有 \(broken) 条解不开，可能被改过") }
}

let arguments = CommandLine.arguments
guard arguments.count >= 3 else { fail("用法：enclave.swift <create|open> <目录>") }
let directory = URL(filePath: arguments[2])
do {
  switch arguments[1] {
  case "create": try create(directory, needsOwner: arguments.dropFirst(3).first != "no-owner")
  case "open": try open(directory)
  default: fail("不认识的动作：\(arguments[1])")
  }
} catch { fail("\(error.localizedDescription)") }
