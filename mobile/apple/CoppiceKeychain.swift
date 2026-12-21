import Foundation
import LocalAuthentication
import Security

/// Device-only Keychain CAS, with no synchronization, prompt or disk fallback.
/// Uses a random 32-byte CAS version token per write so plaintext Keychain attributes never leak secret hashes.
/// Qualify access groups, locked-device behavior and process contention on devices.
public final class CoppiceKeychain:CoppiceKeyProvider {
    private let service:String,accessGroup:String?
    public init(service:String,accessGroup:String?=nil)throws {
        guard !service.isEmpty,service.utf8.count<=256,!service.contains("\0") else{throw CoppiceFailure(status:1,code:"invalid_namespace")}
        self.service=service;self.accessGroup=accessGroup
    }
    private func randomVersion()throws->Data {
        var bytes=[UInt8](repeating:0,count:32)
        guard SecRandomCopyBytes(kSecRandomDefault,bytes.count,&bytes)==errSecSuccess else{throw CoppiceFailure(status:1,code:"protected_storage_unavailable")}
        return Data(bytes)
    }
    private func query(_ name:String)throws->[String:Any] {
        guard !name.isEmpty,name.utf8.count<=1024,!name.contains("\0") else{throw CoppiceFailure(status:1,code:"invalid_key_name")}
        let context=LAContext();context.interactionNotAllowed=true
        var q:[String:Any]=[kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:service,kSecAttrAccount as String:name,kSecAttrSynchronizable as String:false,kSecUseDataProtectionKeychain as String:true,kSecUseAuthenticationContext as String:context]
        if let accessGroup {q[kSecAttrAccessGroup as String]=accessGroup}
        return q
    }
    public func read(_ name:String)throws->Data? {
        var q=try query(name);q[kSecReturnAttributes as String]=true;q[kSecReturnData as String]=true;q[kSecMatchLimit as String]=kSecMatchLimitOne
        var result:CFTypeRef?;let status=SecItemCopyMatching(q as CFDictionary,&result)
        if status==errSecItemNotFound{return nil}
        guard status==errSecSuccess,let record=result as? [String:Any],let value=record[kSecValueData as String] as? Data,let version=record[kSecAttrGeneric as String] as? Data,value.count<=4096,version.count==32 else{throw CoppiceFailure(status:1,code:"protected_storage_unavailable")}
        return version+value
    }
    public func compareExchange(_ name:String,expected:Data?,value:Data)throws->Bool {
        guard value.count<=4096,expected==nil || expected?.count==32 else{throw CoppiceFailure(status:1,code:"invalid_key_value")}
        var q=try query(name)
        let version=try randomVersion()
        let attributes:[String:Any]=[kSecValueData as String:value,kSecAttrGeneric as String:version,kSecAttrAccessible as String:kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        let status:OSStatus
        if let expected {q[kSecAttrGeneric as String]=expected;status=SecItemUpdate(q as CFDictionary,attributes as CFDictionary);if status==errSecItemNotFound{return false}}
        else {q.merge(attributes){_,new in new};status=SecItemAdd(q as CFDictionary,nil);if status==errSecDuplicateItem{return false}}
        guard status==errSecSuccess else{throw CoppiceFailure(status:1,code:"protected_storage_unavailable")};return true
    }
    public func delete(_ name:String,expected:Data)throws->Bool {
        guard expected.count==32 else{throw CoppiceFailure(status:1,code:"invalid_key_version")}
        var q=try query(name);q[kSecAttrGeneric as String]=expected
        let status=SecItemDelete(q as CFDictionary);if status==errSecItemNotFound{return false}
        guard status==errSecSuccess else{throw CoppiceFailure(status:1,code:"protected_storage_unavailable")};return true
    }
}
