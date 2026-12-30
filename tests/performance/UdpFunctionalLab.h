#pragma once

#include <cstdio>
#include <cstring>

namespace miga::runtime::lab253 {
inline bool Requested(const char* name) {
    char request[64]{};
    FILE* f = nullptr;
    if (_wfopen_s(&f, LR"(C:\Program Files\MIGA-253\fault.txt)", L"rb") != 0) return false;
    const auto length = fread(request, 1, sizeof(request), f);
    fclose(f);
    return length == strlen(name) && !memcmp(name, request, length);
}

inline bool Fault(const char* name) {
    if (!Requested(name)) return false;
    FILE* f = nullptr;
    if (_wfopen_s(&f, LR"(C:\Program Files\MIGA-253\hits.tsv)", L"ab") == 0) {
        fprintf(f, "%llu\t%s\n", GetTickCount64(), name);
        fclose(f);
    }
    return true;
}

inline void Capture(const unsigned char* ip, size_t size, DWORD index, bool outbound) {
    if (size < 20 || ip[0] >> 4 != 4) return;
    const size_t offset = (ip[0] & 15u) * 4u;
    if (offset < 20 || size < offset) return;
    FILE* f = nullptr;
    if (_wfopen_s(&f, LR"(C:\Program Files\MIGA-253\capture.tsv)", L"ab") != 0) return;
    const auto word = [&](size_t pos) { return (unsigned(ip[pos]) << 8) | ip[pos + 1]; };
    const bool ports = !(word(6) & 8191) && size >= offset + 4;
    fprintf(f, "%llu\t%lu\t%d\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%u\n",
        GetTickCount64(), index, int(outbound), unsigned(ip[9]), word(4), word(6) & 8191,
        (word(12) << 16) | word(14), (word(16) << 16) | word(18),
        ports ? word(offset) : 0u, ports ? word(offset + 2) : 0u, word(2), unsigned(ip[8]));
    fclose(f);
}
}
