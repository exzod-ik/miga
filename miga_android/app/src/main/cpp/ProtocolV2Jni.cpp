#include <jni.h>
#include <sodium.h>
#include <android/log.h>
#include "../../../../../miga_client/include/ProtocolV2Session.h"
#include "ProtocolV2Packets.h"
#include "ProtocolV3.h"
#include "ControlPortSignature.h"
#include <memory>
#include <algorithm>
#include <atomic>

namespace {
using namespace miga::v2;
constexpr uint32_t tunnelAddress = 0x0afe5302;
constexpr Address6 tunnelAddress6{0xfd, 0x53, 0x4d, 0x49, 0x47, 0x41, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2};
struct Context {
    std::atomic<int> data{-1};
    std::atomic<bool> transfer{false};
    std::shared_ptr<ProtocolV2Session> session;
    Ipv4Reassembler fragments;
    Id probe{};
    Id probeSession{};
    uint64_t probeSessionGeneration = 0;
    uint64_t probePath = 0;
    bool awaitingProbeReply = false;
    bool firstProbeReplyReceived = false;
    bool pathAuthenticated = false;
    uint64_t decodedAuthenticatedPath = 0;
    uint64_t UpdateProbePath(const SessionSnapshot& state) {
        if (probePath == 0 || probeSession != state.session || probeSessionGeneration != state.generation) {
            probeSession = state.session;
            probeSessionGeneration = state.generation;
            awaitingProbeReply = false;
            firstProbeReplyReceived = false;
            pathAuthenticated = false;
            ++probePath;
        }
        return probePath;
    }
    ~Context() {
        if (session) session->Stop();
        if (const int fd = data.load(); fd >= 0) close(fd);
    }
};
Context* Get(jlong handle) { return reinterpret_cast<Context*>(handle); }
Bytes Read(JNIEnv* env, jbyteArray input) {
    if (!input) return {};
    const auto size = env->GetArrayLength(input);
    if (size <= 0 || size > 65535) return {};
    Bytes result(size);
    env->GetByteArrayRegion(input, 0, size, reinterpret_cast<jbyte*>(result.data()));
    return result;
}
jbyteArray Write(JNIEnv* env, const Bytes& bytes) {
    if (bytes.empty()) return nullptr;
    auto result = env->NewByteArray(static_cast<jsize>(bytes.size()));
    if (result) env->SetByteArrayRegion(result, 0, static_cast<jsize>(bytes.size()), reinterpret_cast<const jbyte*>(bytes.data()));
    return result;
}
}
extern "C" JNIEXPORT jlong JNICALL Java_org_miga_android_ProtocolV2Native_open(JNIEnv* env, jobject, jstring text, jint ip, jint data, jint control, jboolean legacy, jboolean mobile, jint warmupCount, jint warmupSize, jint warmupFill, jint warmupPause, jint warmupContent, jboolean automatic, jboolean limitToV20) {
    try {
        if (!text || !miga::v2::Initialize()) return 0;
        const char* characters = env->GetStringUTFChars(text, nullptr);
        if (!characters) return 0;
        std::string encoded(characters);
        env->ReleaseStringUTFChars(text, characters);
        Invitation invitation;
        if (!ParseInvitation(encoded, invitation)) return 0;
        auto context = std::make_unique<Context>();
        context->data.store(dup(data));
        const int dataSocket = context->data.load();
        if (dataSocket < 0) return 0;
        context->session = std::make_shared<ProtocolV2Session>(invitation, htonl(static_cast<uint32_t>(ip)), dataSocket,
            legacy ? ProtocolV2Session::LoginMode::LegacyUtc : ProtocolV2Session::LoginMode::Challenge,
            MobilePathOptions{mobile == JNI_TRUE, warmupCount, warmupSize, warmupFill, warmupPause, warmupContent != 0});
        if (limitToV20) context->session->LimitToV20();
        else if (automatic) context->session->SetTransportOffer(miga::v3::Revision,
            [owner = context.get()](uint32_t) { owner->transfer.store(true); });
        context->session->SetMaximumPayload(1408);
        const auto controlCopy = dup(control);

        if (controlCopy < 0 || !context->session->Start(tunnelAddress, controlCopy)) return 0;
        return reinterpret_cast<jlong>(context.release());
    } catch (...) { return 0; }
}
extern "C" JNIEXPORT jboolean JNICALL Java_org_miga_android_ProtocolV2Native_transfer(JNIEnv*, jobject, jlong handle) {
    return handle && Get(handle)->transfer.load();
}
extern "C" JNIEXPORT jint JNICALL Java_org_miga_android_ProtocolV2Native_port(JNIEnv*, jobject, jlong handle) {
    auto* context = Get(handle);
    const auto state = context ? context->session->Snapshot() : nullptr;
    return state ? state->port : 0;
}
extern "C" JNIEXPORT jboolean JNICALL Java_org_miga_android_ProtocolV2Native_ready(JNIEnv*, jobject, jlong handle) {
    const auto* context = Get(handle);
    return context && context->session->Status() == "ready";
}
extern "C" JNIEXPORT jboolean JNICALL Java_org_miga_android_ProtocolV2Native_hasNegotiatedUpgrade(JNIEnv*, jobject, jlong handle) {
    const auto* context = Get(handle);
    return context && context->session->HasNegotiatedUpgrade();
}
extern "C" JNIEXPORT jint JNICALL Java_org_miga_android_ProtocolV2Native_refusalReason(JNIEnv*, jobject, jlong handle) {
    const auto* context = Get(handle);
    if (!context || !context->session) return 0;
    const auto refusal = context->session->LastRefusal();
    return refusal.present ? static_cast<jint>(static_cast<uint16_t>(refusal.reason)) : 0;
}
extern "C" JNIEXPORT jint JNICALL Java_org_miga_android_ProtocolV2Native_refusalRetryAfterMs(JNIEnv*, jobject, jlong handle) {
    const auto* context = Get(handle);
    if (!context || !context->session) return 0;
    const auto refusal = context->session->LastRefusal();
    return refusal.present ? static_cast<jint>(refusal.nextRetryMs) : 0;
}
extern "C" JNIEXPORT jboolean JNICALL Java_org_miga_android_ProtocolV2Native_sendStale(JNIEnv*, jobject, jlong handle) {
    auto* context = Get(handle);
    const auto state = context ? context->session->Snapshot() : nullptr;
    return state && context->session->AndroidSendStale(*state);
}
extern "C" JNIEXPORT void JNICALL Java_org_miga_android_ProtocolV2Native_dataSent(JNIEnv*, jobject, jlong handle, jint port) {
    if (auto* context = Get(handle)) context->session->MarkAndroidDataSent(static_cast<uint16_t>(port));
}
extern "C" JNIEXPORT jlong JNICALL Java_org_miga_android_ProtocolV2Native_probePath(JNIEnv*, jobject, jlong handle) {
    auto* context = Get(handle);
    const auto state = context ? context->session->Snapshot() : nullptr;
    return state ? static_cast<jlong>(context->UpdateProbePath(*state)) : 0;
}
extern "C" JNIEXPORT jboolean JNICALL Java_org_miga_android_ProtocolV2Native_authenticatedPath(JNIEnv*, jobject, jlong handle, jlong path, jboolean latestDecode) {
    auto* context = Get(handle);
    const auto state = context ? context->session->Snapshot() : nullptr;
    return state && context->UpdateProbePath(*state) == static_cast<uint64_t>(path) &&
        (latestDecode ? context->decodedAuthenticatedPath == static_cast<uint64_t>(path) : context->pathAuthenticated);
}
extern "C" JNIEXPORT jboolean JNICALL Java_org_miga_android_ProtocolV2Native_legacyPath(JNIEnv*, jobject, jlong handle, jlong path) {
    auto* context = Get(handle);
    const auto state = context ? context->session->Snapshot() : nullptr;
    return state && !state->dataProbeSupported &&
        context->UpdateProbePath(*state) == static_cast<uint64_t>(path);
}
extern "C" JNIEXPORT jboolean JNICALL Java_org_miga_android_ProtocolV2Native_sendProbe(JNIEnv*, jobject, jlong handle, jlong path, jint ip) {
    try {
        auto* context = Get(handle);
        const auto state = context ? context->session->Snapshot() : nullptr;
        if (!state || !state->dataProbeSupported || context->UpdateProbePath(*state) != static_cast<uint64_t>(path)) return JNI_FALSE;
        Random(context->probe.data(), context->probe.size());
        context->awaitingProbeReply = false;
        Bytes packet;
        if (!EncryptDataProbe(state->keys.dataC2S, state->keys.prefixC2S, context->probe, false, packet)) return JNI_FALSE;
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_addr.s_addr = htonl(static_cast<uint32_t>(ip));
        endpoint.sin_port = htons(state->port);
        context->awaitingProbeReply = sendto(context->data.load(), packet.data(), packet.size(), MSG_DONTWAIT,
                   reinterpret_cast<sockaddr*>(&endpoint), sizeof(endpoint)) == static_cast<ssize_t>(packet.size());
        return context->awaitingProbeReply ? JNI_TRUE : JNI_FALSE;
    } catch (...) { return JNI_FALSE; }
}
extern "C" JNIEXPORT jbyteArray JNICALL Java_org_miga_android_ProtocolV2Native_encode(JNIEnv* env, jobject, jlong handle, jbyteArray input, jint port) {
    try {
        auto* context = Get(handle);
        if (!context) return nullptr;
        auto packet = Read(env, input);
        size_t actual = 0; bool keepalive = false;
        const bool v6 = !packet.empty() && (packet[0] >> 4) == 6;
        if (v6 ? !ValidateIpv6(packet.data(), packet.size(), actual)
               : !ValidateInner(packet.data(), packet.size(), actual, keepalive) || keepalive || (packet[0] >> 4) != 4) return nullptr;
        if (actual != packet.size()) return nullptr;
        const auto original = v6 ? tunnelAddress : Get32(packet.data() + 12);
        const auto state = context->session->Snapshot();
        if (!state || !state->addresses.count(original)) { context->session->RequestAddress(original); return nullptr; }
        if (port != state->port) return nullptr;
        const auto id = state->addresses.at(original);
        if (v6) {
            if (!state->ipv6Supported || !Translate6(packet.data(), packet.size(), tunnelAddress6, Virtual6(id), true)) return nullptr;
        } else if (!TranslateAddress(packet.data(), packet.size(), original, id, true)) return nullptr;
        Bytes output;
        if (!EncryptData(state->keys.dataC2S, state->keys.prefixC2S, packet.data(), packet.size(), output, 1408)) return nullptr;
        return Write(env, output);
    } catch (...) { return nullptr; }
}
extern "C" JNIEXPORT jbyteArray JNICALL Java_org_miga_android_ProtocolV2Native_decode(
    JNIEnv* env, jobject, jlong handle, jbyteArray input, jint port, jlongArray receivedAtNanos) {
    try {
        auto* context = Get(handle);
        if (!context) return nullptr;
        context->decodedAuthenticatedPath = 0;
        const auto state = context->session->Snapshot();
        if (!state || state->port != port) return nullptr;
        auto packet = Read(env, input);
        Bytes output;
        if (!DecryptData(state->keys.dataS2C, state->keys.prefixS2C, packet.data(), packet.size(), output))
            return nullptr;
        if (context->session->ReceiveSessionAdmin(*state, output)) return nullptr;
        const auto path = context->UpdateProbePath(*state);
        if (output.empty()) return nullptr;
        if (ClassifyDataRecord(output[0]) == DataRecordKind::IPv6) {
            if (!state->ipv6Supported || !state->addresses.count(tunnelAddress) ||
                !Translate6(output.data(), output.size(), Virtual6(state->addresses.at(tunnelAddress)), tunnelAddress6, false)) return nullptr;
            return Write(env, output);
        }
        if ((output[0] >> 4) != 4) {
            Id token{};
            if (!context->awaitingProbeReply ||
                !ReadDataProbe(state->keys.dataS2C, output, true, token) || token != context->probe) return nullptr;
            context->awaitingProbeReply = false;
            context->pathAuthenticated = true;
            context->decodedAuthenticatedPath = path;
            if (!context->firstProbeReplyReceived) {
                context->firstProbeReplyReceived = true;
                __android_log_print(ANDROID_LOG_INFO, "MigaUdpBuffer",
                                    "first_authenticated_data_probe_reply generation=%llu port=%d",
                                    static_cast<unsigned long long>(state->generation), port);
            }
            return env->NewByteArray(0);
        }
        if (output.size() < 20) return nullptr;
        const auto address = Get32(output.data() + 16);
        const auto found = std::find_if(state->addresses.begin(), state->addresses.end(), [address](const auto& item) { return item.second == address; });
        if (found == state->addresses.end() || !TranslateAddress(output.data(), output.size(), address, found->first, false)) return nullptr;
        if (Get16(output.data() + 6) & 0x3fff) {
            Bytes joined;
            std::string identity(reinterpret_cast<const char*>(state->session.data()), state->session.size());
            identity.append(reinterpret_cast<const char*>(&state->generation), sizeof(state->generation));
            using Clock = std::chrono::steady_clock;
            jlong nanos = 0;
            if (receivedAtNanos) {
                env->GetLongArrayRegion(receivedAtNanos, 0, 1, &nanos);
                if (env->ExceptionCheck()) return nullptr;
            }
            auto receivedAt = Clock::time_point(std::chrono::duration_cast<Clock::duration>(std::chrono::nanoseconds(nanos)));
            if (context->fragments.Add(output.data(), output.size(), joined, identity,
                receivedAtNanos ? &receivedAt : nullptr) != Ipv4Reassembler::Result::Complete) return nullptr;
            if (receivedAtNanos) {
                nanos = std::chrono::duration_cast<std::chrono::nanoseconds>(receivedAt.time_since_epoch()).count();
                env->SetLongArrayRegion(receivedAtNanos, 0, 1, &nanos);
                if (env->ExceptionCheck()) return nullptr;
            }
            output = std::move(joined);
        }
        return Write(env, output);
    } catch (...) { return nullptr; }
}
extern "C" JNIEXPORT jlong JNICALL Java_org_miga_android_ProtocolV2Native_retainAdminSession(
    JNIEnv*, jobject, jlong handle) {
    try {
        const auto* context = Get(handle);
        if (!context || !context->session) return 0;
        return reinterpret_cast<jlong>(new std::shared_ptr<ProtocolV2Session>(context->session));
    } catch (...) { return 0; }
}

extern "C" JNIEXPORT jbyteArray JNICALL Java_org_miga_android_ProtocolV2Native_sessionAdmin(
    JNIEnv* env, jobject, jlong retained, jlong operationHigh, jlong operationLow,
    jint datagramLimit, jbyteArray input, jobject authorization, jintArray dispatch) {
    std::unique_ptr<std::shared_ptr<ProtocolV2Session>> session(
        reinterpret_cast<std::shared_ptr<ProtocolV2Session>*>(retained));
    if (!dispatch || env->GetArrayLength(dispatch) != 1) return nullptr;
    auto delivery = SessionAdminDelivery::NotSent;
    auto send = [&]() -> jbyteArray {
        if (!session || !*session || !authorization || !input) return nullptr;
        const jclass type = env->FindClass("java/util/function/BooleanSupplier");
        if (!type) return nullptr;
        const jmethodID check = env->GetMethodID(type, "getAsBoolean", "()Z");
        env->DeleteLocalRef(type);
        if (!check) return nullptr;
        Bytes id;
        Put64(id, static_cast<uint64_t>(operationHigh));
        Put64(id, static_cast<uint64_t>(operationLow));
        Id operation{};
        std::copy(id.begin(), id.end(), operation.begin());
        const auto budget = datagramLimit < 0 ? MaxAdminDatagram : static_cast<size_t>(datagramLimit);
        const auto command = Read(env, input);
        if (env->ExceptionCheck()) return nullptr;
        const auto result = (*session)->RequestSessionAdmin(operation, command, budget, [&] {
            const bool allowed = env->CallBooleanMethod(authorization, check) == JNI_TRUE;
            if (!env->ExceptionCheck()) return allowed;
            env->ExceptionClear();
            return false;
        }, &delivery);
        return Write(env, Bytes(result.begin(), result.end()));
    };
    jbyteArray reply = nullptr;
    try { reply = send(); } catch (...) {}
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        reply = nullptr;
    }
    const auto outcome = static_cast<jint>(delivery);
    env->SetIntArrayRegion(dispatch, 0, 1, &outcome);
    return reply;
}

extern "C" JNIEXPORT jboolean JNICALL Java_org_miga_android_ProtocolV2Native_rebind(JNIEnv*, jobject, jlong handle, jint data, jint control, jboolean mobile, jint warmupCount, jint warmupSize, jint warmupFill, jint warmupPause, jint warmupContent) {
    auto* context = Get(handle);
    if (!context || !context->session) return JNI_FALSE;
    const int dataCopy = dup(data);
    const int controlCopy = dup(control);
    if (dataCopy < 0 || controlCopy < 0) {
        if (dataCopy >= 0) close(dataCopy);
        if (controlCopy >= 0) close(controlCopy);
        return JNI_FALSE;
    }
    try {
        if (!context->session->RebindSockets(dataCopy, controlCopy, MobilePathOptions{mobile == JNI_TRUE, warmupCount, warmupSize, warmupFill, warmupPause, warmupContent != 0})) {
            close(dataCopy);
            close(controlCopy);
            return JNI_FALSE;
        }
    } catch (...) {
        close(dataCopy);
        close(controlCopy);
        return JNI_FALSE;
    }
    context->data.store(dataCopy);
    return JNI_TRUE;
}
extern "C" JNIEXPORT void JNICALL Java_org_miga_android_ProtocolV2Native_close(JNIEnv*, jobject, jlong handle) { delete Get(handle); }

extern "C" JNIEXPORT void JNICALL Java_org_miga_android_ProtocolV2Native_setControlPorts(
    JNIEnv*, jobject, jlong handle, jint first, jint last)
{
    if (auto* context = Get(handle); context && first >= 1024 && last >= first && last <= 65535)
        context->session->SetControlPortRange(static_cast<uint16_t>(first), static_cast<uint16_t>(last));
}

extern "C" JNIEXPORT jboolean JNICALL Java_org_miga_android_ProtocolV2Native_verifyControlPorts(
        JNIEnv* env, jobject, jbyteArray keyBytes, jbyteArray signedMessage, jbyteArray proofBytes) {
    const auto rawKey = Read(env, keyBytes);
    const auto message = Read(env, signedMessage);
    const auto rawProof = Read(env, proofBytes);
    miga::v2::Key key{};
    miga::v2::ControlPortSignature proof{};
    if (rawKey.size() != key.size() || rawProof.size() != proof.size() || message.empty() || sodium_init() < 0)
        return JNI_FALSE;
    std::copy(rawKey.begin(), rawKey.end(), key.begin());
    std::copy(rawProof.begin(), rawProof.end(), proof.begin());
    return miga::v2::VerifyControlPorts(key, std::string(message.begin(), message.end()), proof);
}
