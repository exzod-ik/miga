#include <jni.h>
#include "../../../../../miga_client/include/ProtocolV3Session.h"
#include "ProtocolV2Packets.h"
#include <algorithm>
#include <ctime>

namespace {
using namespace miga;
using namespace miga::v3;
constexpr uint32_t local = 0x0afe5302;
constexpr v2::Address6 local6{0xfd, 0x53, 0x4d, 0x49, 0x47, 0x41, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2};
using Clock = Client::Clock;
struct PathState {
    Client client;
    uint16_t port;
    v2::Ipv4Reassembler fragments;
    Bytes reply;
    bool alive = false;
    explicit PathState(const v2::Invitation& inv) : client(inv), port(client.EntryPort(uint64_t(std::time(nullptr))/86400)) {}
};
PathState& Get(jlong handle) { return *reinterpret_cast<PathState*>(handle); }
Bytes Read(JNIEnv* env, jbyteArray input) {
    if (!input) return {};
    auto n = env->GetArrayLength(input);
    if (n <= 0 || n > 65535) return {};
    Bytes result(n);
    env->GetByteArrayRegion(input, 0, n, reinterpret_cast<jbyte*>(result.data()));
    return result;
}
jbyteArray Write(JNIEnv* env, const Bytes& data) {
    if (data.empty()) return nullptr;
    auto result = env->NewByteArray(jsize(data.size()));
    if (result) env->SetByteArrayRegion(result, 0, jsize(data.size()), reinterpret_cast<const jbyte*>(data.data()));
    return result;
}
}

extern "C" JNIEXPORT jlong JNICALL Java_org_miga_android_ProtocolV3Native_open(
    JNIEnv* env, jobject, jstring encoded, jlong previous) {
    try {
        if (!encoded || !v2::Initialize()) return 0;
        const auto* text = env->GetStringUTFChars(encoded, nullptr);
        if (!text) return 0;
        const std::string invitation(text);
        env->ReleaseStringUTFChars(encoded, text);
        v2::Invitation inv;
        if (!v2::ParseInvitation(invitation, inv)) return 0;
        auto state = std::make_unique<PathState>(inv);
        const auto now = Clock::now();
        if (previous ? !state->client.Recover(Get(previous).client, false, now) :
                       !state->client.Start(local, Administration | Ipv6, now)) return 0;
        return reinterpret_cast<jlong>(state.release());
    } catch (...) { return 0; }
}
extern "C" JNIEXPORT void JNICALL Java_org_miga_android_ProtocolV3Native_close(JNIEnv*, jobject, jlong handle) {
    delete reinterpret_cast<PathState*>(handle);
}
extern "C" JNIEXPORT jint JNICALL Java_org_miga_android_ProtocolV3Native_port(JNIEnv*, jobject, jlong handle) {
    return Get(handle).port;
}
extern "C" JNIEXPORT jint JNICALL Java_org_miga_android_ProtocolV3Native_phase(JNIEnv*, jobject, jlong handle) {
    return jint(Get(handle).client.Phase());
}
extern "C" JNIEXPORT jlong JNICALL Java_org_miga_android_ProtocolV3Native_generation(JNIEnv*, jobject, jlong handle) {
    auto* state = Get(handle).client.Current(Clock::now());
    return state ? jlong(state->path.generation) : 0;
}
extern "C" JNIEXPORT jstring JNICALL Java_org_miga_android_ProtocolV3Native_status(JNIEnv* env, jobject, jlong handle) {
    auto& c = Get(handle).client;
    const auto* state = c.Current(Clock::now());
    const auto text = c.Error().empty() ? state ? "ready/" + std::to_string(state->path.generation) +
        ((state->capabilities & Ipv6) ? "/dual" : "/ipv4") : "phase/" + std::to_string(int(c.Phase())) : c.Error();
    return env->NewStringUTF(text.c_str());
}
extern "C" JNIEXPORT jbyteArray JNICALL Java_org_miga_android_ProtocolV3Native_poll(JNIEnv* env, jobject, jlong handle) {
    try { return Write(env, Get(handle).client.Poll(Clock::now())); } catch (...) { return nullptr; }
}
extern "C" JNIEXPORT jbyteArray JNICALL Java_org_miga_android_ProtocolV3Native_earlyChannelBind(JNIEnv* env, jobject, jlong handle) {
    try { return Write(env, Get(handle).client.EarlyChannelBind()); } catch (...) { return nullptr; }
}
extern "C" JNIEXPORT jboolean JNICALL Java_org_miga_android_ProtocolV3Native_request(
    JNIEnv* env, jobject, jlong handle, jint kind, jlong high, jlong low, jbyteArray command) {
    try {
        auto& state = Get(handle);
        Id id{};
        auto type = kind == 0 ? Type::Probe : kind == 1 ? Type::AdminRequest : Type::Close;
        if (type == Type::AdminRequest) {
            Bytes bytes;
            v2::Put64(bytes, uint64_t(high));
            v2::Put64(bytes, uint64_t(low));
            std::copy(bytes.begin(), bytes.end(), id.begin());
            state.reply.clear();
        } else v2::Random(id.data(), id.size());
        return state.client.Request(type, id, Read(env, command), Clock::now());
    } catch (...) { return JNI_FALSE; }
}
extern "C" JNIEXPORT jbyteArray JNICALL Java_org_miga_android_ProtocolV3Native_reply(JNIEnv* env, jobject, jlong handle) {
    auto& reply = Get(handle).reply;
    auto result = Write(env, reply);
    reply.clear();
    return result;
}
extern "C" JNIEXPORT jboolean JNICALL Java_org_miga_android_ProtocolV3Native_replied(JNIEnv*, jobject, jlong handle) {
    auto& state = Get(handle);
    const bool result = state.alive;
    state.alive = false;
    return result;
}
extern "C" JNIEXPORT jbyteArray JNICALL Java_org_miga_android_ProtocolV3Native_encode(
    JNIEnv* env, jobject, jlong handle, jbyteArray input) {
    try {
        auto& c = Get(handle).client;
        const auto now = Clock::now();
        const auto* state = c.Current(now);
        if (!state || !state->addresses.count(local)) return nullptr;
        const auto id = state->addresses.at(local);
        auto ip = Read(env, input);
        if (ip.empty()) return nullptr;
        if ((ip[0] >> 4) == 6 ? !v2::Translate6(ip.data(), ip.size(), local6, v2::Virtual6(id), true, false) :
                                !v2::TranslateAddress(ip.data(), ip.size(), local, id, true)) return nullptr;
        Bytes wire;
        if (!c.Encode(ip.data(), ip.size(), now, wire)) return nullptr;
        return Write(env, wire);
    } catch (...) { return nullptr; }
}
extern "C" JNIEXPORT jbyteArray JNICALL Java_org_miga_android_ProtocolV3Native_receive(
    JNIEnv* env, jobject, jlong handle, jbyteArray input) {
    try {
        auto& state = Get(handle);
        const auto now = Clock::now();
        auto wire = Read(env, input);
        Bytes ip;
        const auto event = state.client.Receive(wire.data(), wire.size(), now, ip);
        if (event == Client::Event::Alive) state.alive = true;
        if (event == Client::Event::Admin && ip.size() > 19) state.reply.assign(ip.begin() + 19, ip.end());
        const auto* snapshot = state.client.Current(now);
        if (event != Client::Event::Data || !snapshot || !snapshot->addresses.count(local)) return nullptr;
        const auto id = snapshot->addresses.at(local);
        if ((ip[0] >> 4) == 6) {
            if (!v2::Translate6(ip.data(), ip.size(), v2::Virtual6(id), local6, false)) return nullptr;
        } else {
            if (!v2::TranslateAddress(ip.data(), ip.size(), id, local, false)) return nullptr;
            if (v2::Get16(ip.data() + 6) & 0x3fff) {
                Bytes joined;
                if (state.fragments.Add(ip.data(), ip.size(), joined, "v3") != v2::Ipv4Reassembler::Result::Complete)
                    return nullptr;
                ip = std::move(joined);
            }
        }
        return Write(env, ip);
    } catch (...) { return nullptr; }
}
