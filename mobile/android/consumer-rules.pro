# Native callbacks look up these exact names and signatures.
-keep class org.coppice.client.CoppiceKeyStore {
    public byte[] read(java.lang.String);
    public boolean compareExchange(java.lang.String, byte[], byte[]);
    public boolean delete(java.lang.String, byte[]);
}
-keep class org.coppice.client.CoppiceNative { *; }
-keep class org.coppice.client.CoppiceFailure { public <init>(int, java.lang.String); }
-keepclassmembers class * implements org.coppice.client.CoppiceKeyProvider {
    public byte[] read(java.lang.String);
    public boolean compareExchange(java.lang.String, byte[], byte[]);
    public boolean delete(java.lang.String, byte[]);
}
-keepclassmembers class * implements org.coppice.client.CoppiceByteTransport {
    public byte[] exchange(int, byte[], byte[]);
}
-keepclassmembers class * implements org.coppice.client.CoppiceApprovalPolicy {
    public boolean authorize(byte[]);
}
