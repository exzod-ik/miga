-keep class org.miga.android.ProtocolV2Native {
    native <methods>;
}

-keep class hev.htproxy.TProxyService {
    native <methods>;
}

# JSch resolves SSH providers and authentication implementations by class name.
-keep class com.jcraft.jsch.** extends com.jcraft.jsch.KeyExchange { *; }
-keep class com.jcraft.jsch.** extends com.jcraft.jsch.UserAuth { *; }
-keep class com.jcraft.jsch.jce.** { *; }
-keep class com.jcraft.jsch.CipherNone { *; }
-keep class com.jcraft.jsch.juz.** { *; }
# Package-private SSH algorithm constructors require the reflective caller in the same package.
-keep,allowshrinking class com.jcraft.jsch.* { *; }
