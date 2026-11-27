import Foundation
#if canImport(CoppiceMobile)
import CoppiceMobile
#endif

/// Independent device-only storage with durable, cross-process CAS. Read returns
/// version[32] || value[0...4096]. Throw on locked/missing protection or I/O errors.
public protocol CoppiceKeyProvider: AnyObject {
    func read(_ name:String)throws->Data?
    func compareExchange(_ name:String,expected:Data?,value:Data)throws->Bool
    func delete(_ name:String,expected:Data)throws->Bool
}
/// Called synchronously on a Rust worker, with borrowed bytes. Enforce a finite
/// deadline, authenticate the route and never reenter Coppice from this callback.
public protocol CoppiceByteTransport: AnyObject {
    func exchange(kind:UInt32,route:Data,request:Data)throws->Data
}
/// Inspect a complete private proposal against independently authenticated
/// account bindings and previously recorded consent. Never wait for UI or call
/// back into the engine here. False/throw refuses approval.
public protocol CoppiceApprovalPolicy: AnyObject {
    func authorize(_ decision:Data)throws->Bool
}
public struct CoppiceFailure:Error,CustomStringConvertible {
    public let status:Int32,code:String
    public var description:String {"Coppice: \(code)"}
}
private final class CoppiceKeysContext {let value:CoppiceKeyProvider;init(_ value:CoppiceKeyProvider){self.value=value}}
private final class CoppiceTransportContext {let value:CoppiceByteTransport;init(_ value:CoppiceByteTransport){self.value=value}}
private final class CoppiceApprovalContext {let value:CoppiceApprovalPolicy;init(_ value:CoppiceApprovalPolicy){self.value=value}}

/// A protected endpoint with a private serialized worker. All methods block;
/// call them off the UI thread. Calls may race with close and then fail closed.
/// Commands/replies use the versioned JSON ABI. Do not log their private payloads.
public final class CoppiceEndpoint:CustomStringConvertible {
    private let lock=NSLock()
    private var handle:UInt64
    public var description:String {"CoppiceEndpoint([redacted])"}
    fileprivate init(_ handle:UInt64){self.handle=handle}
    fileprivate static func result(_ value:CoppiceResponse)throws->Data {
        defer{coppice_mobile_free(value.data,value.length)}
        guard let pointer=value.data,value.length<=8*1024*1024 else{throw CoppiceFailure(status:4,code:"invalid_response")}
        let data=Data(bytes:pointer,count:value.length)
        guard value.status==0 else {
            let error=(try? JSONSerialization.jsonObject(with:data)) as? [String:Any]
            throw CoppiceFailure(status:value.status,code:error?["error"] as? String ?? "native_error")
        }
        return data
    }
    fileprivate static func keyCallbacks(_ keys:CoppiceKeyProvider)->CoppiceKeyStoreCallbacks {
        CoppiceKeyStoreCallbacks(
            context:Unmanaged.passRetained(CoppiceKeysContext(keys)).toOpaque(),
            read:{ctx,name,size,out,capacity,length in
                guard let ctx,let name,let out,let length,size<=1024,let key=String(bytes:UnsafeBufferPointer(start:name,count:size),encoding:.utf8) else{return -1}
                length.pointee=0
                do {
                    guard var value=try Unmanaged<CoppiceKeysContext>.fromOpaque(ctx).takeUnretainedValue().value.read(key) else{return 0}
                    defer{value.resetBytes(in:0..<value.count)}
                    guard value.count>=32,value.count<=min(capacity,4128) else{return -1}
                    value.copyBytes(to:out,count:value.count);length.pointee=value.count;return 1
                }catch{return -1}
            },
            compare_exchange:{ctx,name,size,expected,next,length in
                guard let ctx,let name,let next,size<=1024,length<=4096,let key=String(bytes:UnsafeBufferPointer(start:name,count:size),encoding:.utf8) else{return -1}
                var value=Data(bytes:next,count:length);defer{value.resetBytes(in:0..<value.count)}
                do{return try Unmanaged<CoppiceKeysContext>.fromOpaque(ctx).takeUnretainedValue().value.compareExchange(key,expected:expected.map{Data(bytes:$0,count:32)},value:value) ? 1:0}catch{return -1}
            },
            delete_value:{ctx,name,size,expected in
                guard let ctx,let name,let expected,size<=1024,let key=String(bytes:UnsafeBufferPointer(start:name,count:size),encoding:.utf8) else{return -1}
                do{return try Unmanaged<CoppiceKeysContext>.fromOpaque(ctx).takeUnretainedValue().value.delete(key,expected:Data(bytes:expected,count:32)) ? 1:0}catch{return -1}
            },
            release:{ctx in if let ctx{Unmanaged<CoppiceKeysContext>.fromOpaque(ctx).release()}}
        )
    }
    public static func open(configuration:Data,keys:CoppiceKeyProvider,transport:CoppiceByteTransport)throws->CoppiceEndpoint {
        guard !configuration.isEmpty,configuration.count<=4*1024*1024 else{throw CoppiceFailure(status:1,code:"limit")}
        var keyCallbacks=keyCallbacks(keys)
        var transportCallbacks=CoppiceTransportCallbacks(
            context:Unmanaged.passRetained(CoppiceTransportContext(transport)).toOpaque(),
            exchange:{ctx,kind,route,request,length,out,capacity,count in
                guard let ctx,let route,let request,let out,let count,kind<=1,length<=8*1024*1024 else{return -1}
                count.pointee=0
                do {
                    let bytes=try Unmanaged<CoppiceTransportContext>.fromOpaque(ctx).takeUnretainedValue().value.exchange(kind:kind,route:Data(bytes:route,count:32),request:Data(bytes:request,count:length))
                    guard bytes.count<=capacity else{return -1}
                    bytes.copyBytes(to:out,count:bytes.count);count.pointee=bytes.count;return 1
                }catch{return -1}
            },
            release:{ctx in if let ctx{Unmanaged<CoppiceTransportContext>.fromOpaque(ctx).release()}}
        )
        var handle:UInt64=0
        let response=configuration.withUnsafeBytes{coppice_mobile_open($0.bindMemory(to:UInt8.self).baseAddress,configuration.count,&keyCallbacks,&transportCallbacks,&handle)}
        _ = try result(response)
        guard handle != 0 else{throw CoppiceFailure(status:4,code:"invalid_handle")}
        return CoppiceEndpoint(handle)
    }
    public func call(_ command:Data)throws->Data {
        guard !command.isEmpty,command.count<=4*1024*1024 else{throw CoppiceFailure(status:1,code:"limit")}
        let current=try identifier()
        return try command.withUnsafeBytes{try Self.result(coppice_mobile_call(current,$0.bindMemory(to:UInt8.self).baseAddress,command.count))}
    }
    fileprivate func identifier()throws->UInt64 {
        lock.lock();defer{lock.unlock()}
        guard handle != 0 else{throw CoppiceFailure(status:2,code:"closed")}
        return handle
    }
    public func close()throws {
        lock.lock();let current=handle;handle=0;lock.unlock()
        if current != 0 {
            do {_ = try Self.result(coppice_mobile_close(current))}
            catch let e as CoppiceFailure {
                // A forbidden callback reentry does not consume the Rust handle.
                if e.status==5 {lock.lock();if handle==0{handle=current};lock.unlock()}
                throw e
            }
        }
    }
    deinit {try? close()}
}

/// Independently protected member-held signing log. Losing it is final; there is
/// no seed restore/export operation. All methods block and belong off the UI thread.
public final class CoppiceOwner:CustomStringConvertible {
    private let endpoint:CoppiceEndpoint
    private init(_ endpoint:CoppiceEndpoint){self.endpoint=endpoint}
    public var description:String {"CoppiceOwner([redacted])"}
    public static func open(configuration:Data,keys:CoppiceKeyProvider,policy:CoppiceApprovalPolicy)throws->CoppiceOwner {
        guard !configuration.isEmpty,configuration.count<=4*1024*1024 else{throw CoppiceFailure(status:1,code:"limit")}
        var keys=CoppiceEndpoint.keyCallbacks(keys)
        var approval=CoppiceApprovalCallbacks(
            context:Unmanaged.passRetained(CoppiceApprovalContext(policy)).toOpaque(),
            authorize:{ctx,decision,length in
                guard let ctx,let decision,length<=4*1024*1024 else{return -1}
                var bytes=Data(bytes:decision,count:length);defer{bytes.resetBytes(in:0..<bytes.count)}
                do{return try Unmanaged<CoppiceApprovalContext>.fromOpaque(ctx).takeUnretainedValue().value.authorize(bytes) ? 1:0}catch{return -1}
            },
            release:{ctx in if let ctx{Unmanaged<CoppiceApprovalContext>.fromOpaque(ctx).release()}}
        )
        var handle:UInt64=0
        let response=configuration.withUnsafeBytes{coppice_mobile_owner_open($0.bindMemory(to:UInt8.self).baseAddress,configuration.count,&keys,&approval,&handle)}
        _ = try CoppiceEndpoint.result(response)
        guard handle != 0 else{throw CoppiceFailure(status:4,code:"invalid_handle")}
        return CoppiceOwner(CoppiceEndpoint(handle))
    }
    public func call(_ command:Data)throws->Data {try endpoint.call(command)}
    /// Process a sealed frame from the network on this owner worker.
    public func handleSealed(_ frame:Data)throws->Data {
        guard !frame.isEmpty,frame.count<=8*1024*1024 else{throw CoppiceFailure(status:1,code:"limit")}
        let current=try endpoint.identifier()
        return try frame.withUnsafeBytes {try CoppiceEndpoint.result(coppice_mobile_owner_rpc(current,$0.bindMemory(to:UInt8.self).baseAddress,frame.count))}
    }
    public func close()throws {try endpoint.close()}
    /// Use a one-way internal sealed route; Rust checks this owner's group/anchor.
    /// A closed owner requires reopening clients with the new owner handle.
    public func openEndpoint(configuration:Data,keys:CoppiceKeyProvider,transport:CoppiceByteTransport)throws->CoppiceEndpoint {
        guard configuration.count<=4*1024*1024,var object=try JSONSerialization.jsonObject(with:configuration) as? [String:Any],object["local_owner"]==nil else{throw CoppiceFailure(status:1,code:"malformed")}
        object["local_owner"]=try endpoint.identifier()
        var bytes=try JSONSerialization.data(withJSONObject:object);defer{bytes.resetBytes(in:0..<bytes.count)}
        return try CoppiceEndpoint.open(configuration:bytes,keys:keys,transport:transport)
    }
}

/// A recipient setup request with independently pinned group/owner and a protected
/// ephemeral key. Accept imports no membership/history. Retire after durable fresh
/// endpoint creation; close alone preserves the request for interrupted enrollment.
public final class CoppiceBootstrap:CustomStringConvertible {
    private let endpoint:CoppiceEndpoint
    private init(_ endpoint:CoppiceEndpoint){self.endpoint=endpoint}
    public var description:String {"CoppiceBootstrap([redacted])"}
    public static func open(configuration:Data,keys:CoppiceKeyProvider)throws->CoppiceBootstrap {
        guard !configuration.isEmpty,configuration.count<=4*1024*1024 else{throw CoppiceFailure(status:1,code:"limit")}
        var keys=CoppiceEndpoint.keyCallbacks(keys),handle:UInt64=0
        let response=configuration.withUnsafeBytes{coppice_mobile_bootstrap_open($0.bindMemory(to:UInt8.self).baseAddress,configuration.count,&keys,&handle)}
        _ = try CoppiceEndpoint.result(response)
        guard handle != 0 else{throw CoppiceFailure(status:4,code:"invalid_handle")}
        return CoppiceBootstrap(CoppiceEndpoint(handle))
    }
    public func call(_ command:Data)throws->Data {try endpoint.call(command)}
    public func close()throws {try endpoint.close()}
}

/// Application-independent account credentials and monotonic authorization pins.
/// Private credentials stay in the key provider; roots are derived only for an
/// explicit seed-owned operation. Methods block and belong off the UI thread.
public final class CoppiceAccount:CustomStringConvertible {
    private let endpoint:CoppiceEndpoint
    private init(_ endpoint:CoppiceEndpoint){self.endpoint=endpoint}
    public var description:String {"CoppiceAccount([redacted])"}
    public static func open(configuration:Data,keys:CoppiceKeyProvider)throws->CoppiceAccount {
        guard !configuration.isEmpty,configuration.count<=4*1024*1024 else{throw CoppiceFailure(status:1,code:"limit")}
        var keys=CoppiceEndpoint.keyCallbacks(keys),handle:UInt64=0
        let response=configuration.withUnsafeBytes{coppice_mobile_account_open($0.bindMemory(to:UInt8.self).baseAddress,configuration.count,&keys,&handle)}
        _ = try CoppiceEndpoint.result(response)
        guard handle != 0 else{throw CoppiceFailure(status:4,code:"invalid_handle")}
        return CoppiceAccount(CoppiceEndpoint(handle))
    }
    public func call(_ command:Data)throws->Data {try endpoint.call(command)}
    /// Sign exact body bytes (0...8 MiB). Metadata JSON contains statement,
    /// method, target and timestamp; it must not contain a body or body hash.
    public func request(metadata:Data,body:Data)throws->Data {
        guard !metadata.isEmpty,metadata.count<=4*1024*1024,body.count<=8*1024*1024 else{throw CoppiceFailure(status:1,code:"limit")}
        let current=try endpoint.identifier()
        return try metadata.withUnsafeBytes {meta in
            try body.withUnsafeBytes {bytes in
                try CoppiceEndpoint.result(coppice_mobile_account_request(current,meta.bindMemory(to:UInt8.self).baseAddress,metadata.count,bytes.bindMemory(to:UInt8.self).baseAddress,body.count))
            }
        }
    }
    public func close()throws {try endpoint.close()}
}
/// Stateless public identity derivation and checks, off the UI thread. Never log
/// seed/body inputs. Verification does not consume nonces or establish freshness.
public enum CoppiceIdentity {
    public static func call(_ command:Data)throws->Data {
        guard !command.isEmpty,command.count<=4*1024*1024 else{throw CoppiceFailure(status:1,code:"limit")}
        return try command.withUnsafeBytes{try CoppiceEndpoint.result(coppice_mobile_identity($0.bindMemory(to:UInt8.self).baseAddress,command.count))}
    }
}

/// Witnessed opaque application records, independent of protocol snapshots.
/// All methods block; use off UI and never back up/clone the device's store.
public final class CoppiceRecords:CustomStringConvertible {
    private let endpoint:CoppiceEndpoint
    private init(_ endpoint:CoppiceEndpoint){self.endpoint=endpoint}
    public var description:String {"CoppiceRecords([redacted])"}
    public static func open(configuration:Data,keys:CoppiceKeyProvider)throws->CoppiceRecords {
        guard !configuration.isEmpty,configuration.count<=4*1024*1024 else{throw CoppiceFailure(status:1,code:"limit")}
        var keys=CoppiceEndpoint.keyCallbacks(keys),handle:UInt64=0
        let response=configuration.withUnsafeBytes{coppice_mobile_records_open($0.bindMemory(to:UInt8.self).baseAddress,configuration.count,&keys,&handle)}
        _ = try CoppiceEndpoint.result(response)
        guard handle != 0 else{throw CoppiceFailure(status:4,code:"invalid_handle")}
        return CoppiceRecords(CoppiceEndpoint(handle))
    }
    public func call(_ command:Data)throws->Data {try endpoint.call(command)}
    public func close()throws {try endpoint.close()}
}
