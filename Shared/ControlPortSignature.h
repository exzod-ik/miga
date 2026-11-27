#pragma once

#include "ProtocolV2.h"
#include <algorithm>
#include <sodium.h>
#include <string_view>

namespace miga::v2 {
inline constexpr std::string_view ControlPortDomain = "MIGA-CONTROL-PORTS-UPDATE-2\n";
using ControlPortSignature = std::array<uint8_t, crypto_sign_PUBLICKEYBYTES + crypto_sign_BYTES>;

inline bool VerifyControlPorts(const Key& serverKey, const std::string& message,
                               const ControlPortSignature& proof)
{
    Key converted{};
    return (proof[31] & 0x80) == 0 &&
           crypto_sign_ed25519_pk_to_curve25519(converted.data(), proof.data()) == 0 &&
           sodium_memcmp(converted.data(), serverKey.data(), converted.size()) == 0 &&
           crypto_sign_verify_detached(proof.data() + crypto_sign_PUBLICKEYBYTES,
                                       reinterpret_cast<const uint8_t*>(message.data()), message.size(), proof.data()) == 0;
}

inline bool SignControlPorts(const Key& privateKey, const std::string& message, ControlPortSignature& proof)
{
    // XEd25519, Signal specification sections 2–3 and 5. Carry the Edwards point in
    // the proof so verification can use libsodium to match it to the pinned X25519 key.
    struct SigningState {
        std::array<uint8_t, 64> wide{}, random{};
        Key scalar{}, negated{}, nonce{}, challenge{}, product{};
        crypto_hash_sha512_state hash{};
        ~SigningState() { sodium_memzero(this, sizeof(*this)); }
    } state;
    std::copy(privateKey.begin(), privateKey.end(), state.wide.begin());
    state.wide[0] &= 248;
    state.wide[31] = (state.wide[31] & 127) | 64;
    crypto_core_ed25519_scalar_reduce(state.scalar.data(), state.wide.data());
    if (crypto_scalarmult_ed25519_base_noclamp(proof.data(), state.scalar.data()) != 0)
        return false;
    const auto negateMask = static_cast<uint8_t>(0u - (proof[31] >> 7));
    proof[31] &= 127;
    crypto_core_ed25519_scalar_negate(state.negated.data(), state.scalar.data());
    for (size_t i = 0; i < state.scalar.size(); ++i)
        state.scalar[i] ^= (state.scalar[i] ^ state.negated[i]) & negateMask;

    Key prefix{};
    prefix.fill(0xff);
    prefix[0] = 0xfe;
    randombytes_buf(state.random.data(), state.random.size());
    const auto* data = reinterpret_cast<const uint8_t*>(message.data());
    crypto_hash_sha512_init(&state.hash);
    crypto_hash_sha512_update(&state.hash, prefix.data(), prefix.size());
    crypto_hash_sha512_update(&state.hash, state.scalar.data(), state.scalar.size());
    crypto_hash_sha512_update(&state.hash, data, message.size());
    crypto_hash_sha512_update(&state.hash, state.random.data(), state.random.size());
    crypto_hash_sha512_final(&state.hash, state.wide.data());
    crypto_core_ed25519_scalar_reduce(state.nonce.data(), state.wide.data());
    uint8_t* encodedNonce = proof.data() + crypto_sign_PUBLICKEYBYTES;
    if (crypto_scalarmult_ed25519_base_noclamp(encodedNonce, state.nonce.data()) != 0)
        return false;
    crypto_hash_sha512_init(&state.hash);
    crypto_hash_sha512_update(&state.hash, encodedNonce, 32);
    crypto_hash_sha512_update(&state.hash, proof.data(), crypto_sign_PUBLICKEYBYTES);
    crypto_hash_sha512_update(&state.hash, data, message.size());
    crypto_hash_sha512_final(&state.hash, state.wide.data());
    crypto_core_ed25519_scalar_reduce(state.challenge.data(), state.wide.data());
    crypto_core_ed25519_scalar_mul(state.product.data(), state.challenge.data(), state.scalar.data());
    crypto_core_ed25519_scalar_add(encodedNonce + 32, state.nonce.data(), state.product.data());
    return true;
}
}
