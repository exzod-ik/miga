#include <jni.h>
#include <sodium.h>
#include <android/log.h>
#include "../../../../../miga_client/include/ProtocolV2Session.h"
#include "ProtocolV2Packets.h"
#include "ControlPortSignature.h"
#include <memory>
#include <algorithm>
#include <atomic>

namespace {
using namespace miga::v2;
struct Context {
    std::atomic<int> data{-1};
    std::unique_ptr<ProtocolV2Session> session;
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
    // Generation in which the server first proved it tags its datagrams; from then on an
    // untagged reply is treated as an attempt to strip the authentication.
    uint64_t serverTaggedPath = 0;
    uint32_t untaggedDrops = 0;
    // Replay window over the server's authenticated counters. It is bound to the session snapshot
    // that decrypted the datagram, so a new generation (new work port, key or session) starts a
    // fresh window instead of comparing against counters of the previous one.
    ReceiveReplayWindow receiveWindow;
    uint32_t replayedDrops = 0;
    ~Context() { session.reset(); if (const int fd = data.load(); fd >= 0) close(fd); }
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
extern "C" JNIEXPORT jlong JNICALL Java_org_miga_android_ProtocolV2Native_open(JNIEnv* env, jobject, jstring text, jint ip, jint data, jint control, jboolean legacy, jboolean mobile, jint warmupCount, jint warmupSize, jint warmupFill, jint warmupPause, jint warmupContent) {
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
        // The Kotlin transport classifies the physical egress and reads the warmup tuple;
        // the session only stores it for the worker.
        context->session = std::make_unique<ProtocolV2Session>(invitation, htonl(static_cast<uint32_t>(ip)), dataSocket,
            legacy ? ProtocolV2Session::LoginMode::LegacyUtc : ProtocolV2Session::LoginMode::Challenge,
            mobile == JNI_TRUE, warmupCount, warmupSize, warmupFill, warmupPause, warmupContent);
        context->session->SetMaximumPayload(1408);
        const auto controlCopy = dup(control);
        // The VpnService interface always owns 10.254.83.2/32. Start admission
        // as soon as the protected transport exists, even before the first app packet.
        constexpr uint32_t tunnelAddress = 0x0afe5302;
        if (controlCopy < 0 || !context->session->Start(tunnelAddress, controlCopy)) return 0;
        return reinterpret_cast<jlong>(context.release());
    } catch (...) { return 0; }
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
    return state && !state->dataProbeSupported && !state->dataAuthSupported &&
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
        uint64_t counter = 0;
        uint64_t* number = nullptr;
        if (state->dataCounter) {
            counter = state->dataCounter->fetch_add(1, std::memory_order_relaxed);
            number = &counter;
        }
        if (!EncryptDataProbe(state->keys.dataC2S, state->keys.prefixC2S, context->probe, false, packet,
                              state->dataAuthSupported ? &state->keys.dataAuthC2S : nullptr, number)) return JNI_FALSE;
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
        if (!ValidateInner(packet.data(), packet.size(), actual, keepalive) || keepalive || actual != packet.size()) return nullptr;
        const auto original = Get32(packet.data() + 12);
        const auto state = context->session->Snapshot();
        if (!state || !state->addresses.count(original)) { context->session->RequestAddress(original); return nullptr; }
        if (port != state->port || !TranslateAddress(packet.data(), packet.size(), original, state->addresses.at(original), true)) return nullptr;
        Bytes output;
        uint64_t counter = 0;
        uint64_t* number = nullptr;
        if (state->dataCounter) {
            counter = state->dataCounter->fetch_add(1, std::memory_order_relaxed);
            number = &counter;
        }
        if (!EncryptData(state->keys.dataC2S, state->keys.prefixC2S, packet.data(), packet.size(), output, 1408,
                         state->dataAuthSupported ? &state->keys.dataAuthC2S : nullptr, number)) return nullptr;
        return Write(env, output);
    } catch (...) { return nullptr; }
}
extern "C" JNIEXPORT jbyteArray JNICALL Java_org_miga_android_ProtocolV2Native_decode(JNIEnv* env, jobject, jlong handle, jbyteArray input, jint port) {
    try {
        auto* context = Get(handle);
        if (!context) return nullptr;
        context->decodedAuthenticatedPath = 0;
        const auto state = context->session->Snapshot();
        if (!state || state->port != port) return nullptr;
        auto packet = Read(env, input);
        Bytes output;
        bool tagged = false;
        uint64_t counter = 0;
        if (!DecryptData(state->keys.dataS2C, state->keys.prefixS2C, packet.data(), packet.size(), output, &tagged,
                         state->dataAuthSupported ? &state->keys.dataAuthS2C : nullptr, &counter)) return nullptr;
        // Only a tagged datagram carries a counter covered by the MAC; an untagged one still has
        // the random nonce in that field, so the replay window must never see it. The window is
        // checked after the MAC and resets on a new session/generation, so a rekey cannot
        // false-drop the first numbered reply.
        if (tagged && !context->receiveWindow.Accept(state->session, state->generation, counter)) {
            if (context->replayedDrops++ < 5) {
                __android_log_print(ANDROID_LOG_WARN, "MigaUdpBuffer",
                                    "dropped replayed S2C generation=%llu counter=%llu",
                                    static_cast<unsigned long long>(state->generation),
                                    static_cast<unsigned long long>(counter));
            }
            return nullptr;
        }
        const auto path = context->UpdateProbePath(*state);
        if (tagged)
            context->serverTaggedPath = path;
        else if (state->dataAuthSupported && context->serverTaggedPath == path) {
            // Silent here would look exactly like the old "server answers but nothing arrives"
            // failure, so record the first occurrences.
            if (context->untaggedDrops++ < 5) {
                __android_log_print(ANDROID_LOG_WARN, "MigaUdpBuffer", "dropped untagged S2C generation=%llu",
                                    static_cast<unsigned long long>(state->generation));
            }
            return nullptr;
        }
        if (output.empty()) return nullptr;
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
            if (context->fragments.Add(output.data(), output.size(), joined, identity) != Ipv4Reassembler::Result::Complete) return nullptr;
            output = std::move(joined);
        }
        if (tagged) {
            context->pathAuthenticated = true;
            context->decodedAuthenticatedPath = path;
        }
        return Write(env, output);
    } catch (...) { return nullptr; }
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
    // RebindSockets may allocate while queuing the retired descriptors; an exception must not
    // cross the JNI boundary, so both copies are closed here on any failure.
    try {
        if (!context->session->RebindSockets(dataCopy, controlCopy, mobile == JNI_TRUE, warmupCount, warmupSize, warmupFill, warmupPause, warmupContent)) {
            close(dataCopy);
            close(controlCopy);
            return JNI_FALSE;
        }
    } catch (...) {
        close(dataCopy);
        close(controlCopy);
        return JNI_FALSE;
    }
    // RebindSockets took ownership of both copies and closed the previous descriptors,
    // so the context only has to remember the new data socket.
    context->data.store(dataCopy);
    return JNI_TRUE;
}
extern "C" JNIEXPORT void JNICALL Java_org_miga_android_ProtocolV2Native_close(JNIEnv*, jobject, jlong handle) { delete Get(handle); }

extern "C" JNIEXPORT jbyteArray JNICALL Java_org_miga_android_ProtocolV2Native_signAdmin(
        JNIEnv* env, jobject, jbyteArray inputSeed, jbyteArray transcript) {
    auto seed = Read(env, inputSeed);
    if (seed.size() != crypto_sign_SEEDBYTES || sodium_init() < 0) {
        if (!seed.empty()) sodium_memzero(seed.data(), seed.size());
        return nullptr;
    }
    unsigned char publicKey[crypto_sign_PUBLICKEYBYTES];
    unsigned char secretKey[crypto_sign_SECRETKEYBYTES];
    crypto_sign_seed_keypair(publicKey, secretKey, seed.data());
    sodium_memzero(seed.data(), seed.size());
    auto message = Read(env, transcript);
    Bytes result;
    if (!transcript) result.assign(publicKey, publicKey + sizeof(publicKey));
    else if (!message.empty()) {
        result.resize(crypto_sign_BYTES);
        if (crypto_sign_detached(result.data(), nullptr, message.data(), message.size(), secretKey) != 0)
            result.clear();
    }
    sodium_memzero(secretKey, sizeof(secretKey));
    return Write(env, result);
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
