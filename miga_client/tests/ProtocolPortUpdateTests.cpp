#include "../src/ProtocolPortUpdate.h"
#include <cassert>
#include <iostream>

int main()
{
    using namespace miga::v2;
    assert(Initialize());
    Invitation original;
    original.host = "192.0.2.10";
    Key privateKey{};
    assert(NoiseHandshake::GenerateKeypair(privateKey, original.serverKey));
    original.serverSecret.fill(57);
    original.clientId.fill(70);
    original.clientSecret.fill(81);
    const auto key = Base64(original.serverKey.data(), original.serverKey.size());
    const auto message = std::string(ControlPortDomain) + original.host + "\n" + key + "\n10000:15000\n16000:16001";
    ControlPortSignature genuine{}, fake{};
    assert(SignControlPorts(privateKey, message, genuine));
    assert(SignControlPorts(original.serverSecret, message, fake));
    const nlohmann::json update = {
        {"version", 2}, {"host", original.host}, {"server_key", key},
        {"old_ports", {10000, 15000}}, {"new_ports", {16000, 16001}},
        {"proof", Base64(genuine.data(), genuine.size())}
    };
    auto forged = update;
    forged["proof"] = Base64(fake.data(), fake.size());
    assert(!ApplyControlPortUpdate(forged, original));
    auto legacy = update;
    legacy["version"] = 1;
    assert(!ApplyControlPortUpdate(legacy, original));
    for (const auto* field : {"host", "server_key", "proof"}) {
        auto changed = update;
        changed[field] = "tampered";
        assert(!ApplyControlPortUpdate(changed, original));
        assert(original.portStart == 10000 && original.portEnd == 15000);
    }
    auto wrongRange = update;
    wrongRange["new_ports"] = {16000, 16002};
    assert(!ApplyControlPortUpdate(wrongRange, original));
    Invitation wrongServer = original;
    wrongServer.serverKey.fill(58);
    assert(!ApplyControlPortUpdate(update, wrongServer));
    Invitation result = original;
    assert(ApplyControlPortUpdate(update, result));
    assert(result.portStart == 16000 && result.portEnd == 16001);
    assert(result.host == original.host && result.serverKey == original.serverKey && result.serverSecret == original.serverSecret &&
           result.clientId == original.clientId && result.clientSecret == original.clientSecret);
    assert(!ApplyControlPortUpdate(update, result));
    assert(!ApplyControlPortUpdate(forged, result, true));
    assert(ApplyControlPortUpdate(update, result, true));
    assert(result.portStart == 16000 && result.portEnd == 16001);
    for (int trial = 0; trial < 32; ++trial) {
        assert(NoiseHandshake::GenerateKeypair(privateKey, original.serverKey));
        assert(SignControlPorts(privateKey, message, genuine));
        assert(VerifyControlPorts(original.serverKey, message, genuine));
    }
    sodium_memzero(privateKey.data(), privateKey.size());
    std::cout << "PASS X25519-pinned server signatures, shared-secret forgery, tamper and replay rejection, profile identity and secrets retained\n";
}
