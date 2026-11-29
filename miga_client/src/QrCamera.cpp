#include <Windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <wrl/client.h>
#include <fcntl.h>
#include <io.h>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>

using Microsoft::WRL::ComPtr;

namespace {
class CaptureDevices {
public:
    IMFActivate** items = nullptr;
    UINT32 count = 0;

    ~CaptureDevices() {
        for (UINT32 index = 0; index < count; ++index) items[index]->Release();
        CoTaskMemFree(items);
    }
};

bool WriteFrame(IMFSample* sample, UINT32 width, UINT32 height, LONG fallbackStride,
    std::vector<std::uint8_t>& gray) {
    ComPtr<IMFMediaBuffer> buffer;
    if (FAILED(sample->ConvertToContiguousBuffer(&buffer))) return false;
    ComPtr<IMF2DBuffer> image;
    BYTE* row = nullptr;
    LONG stride = fallbackStride;
    bool locked2D = SUCCEEDED(buffer.As(&image)) && SUCCEEDED(image->Lock2D(&row, &stride));
    if (locked2D && (stride < 0 ? -static_cast<std::int64_t>(stride) : stride) < width * 4LL) {
        image->Unlock2D();
        return false;
    }
    if (!locked2D) {
        DWORD bytes = 0;
        if (FAILED(buffer->Lock(&row, nullptr, &bytes))) return false;
        const auto rowBytes = static_cast<std::uint64_t>(stride < 0 ? -static_cast<std::int64_t>(stride) : stride);
        if (rowBytes < width * 4ULL || rowBytes * height > bytes) {
            buffer->Unlock();
            return false;
        }
        if (stride < 0) row += rowBytes * (height - 1);
    }

    for (UINT32 y = 0; y < height; ++y) {
        const BYTE* pixels = row + static_cast<std::ptrdiff_t>(y) * stride;
        for (UINT32 x = 0; x < width; ++x) {
            gray[static_cast<size_t>(y) * width + x] = static_cast<std::uint8_t>(
                (29u * pixels[4 * x] + 150u * pixels[4 * x + 1] + 77u * pixels[4 * x + 2]) >> 8);
        }
    }
    if (locked2D) image->Unlock2D(); else buffer->Unlock();

    const UINT32 header[] = {width, height};
    return std::fwrite(header, sizeof(header), 1, stdout) == 1 &&
        std::fwrite(gray.data(), 1, gray.size(), stdout) == gray.size() && std::fflush(stdout) == 0;
}

int ReadFrames(IMFSourceReader* reader) {
    UINT32 width = 0, height = 0;
    LONG stride = 0;
    std::vector<std::uint8_t> gray;
    ULONGLONG lastWritten = 0;
    for (;;) {
        DWORD flags = 0;
        ComPtr<IMFSample> sample;
        if (FAILED(reader->ReadSample(MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, nullptr, &flags, nullptr, &sample)) ||
            (flags & (MF_SOURCE_READERF_ERROR | MF_SOURCE_READERF_ENDOFSTREAM))) return 3;
        if (!width || (flags & MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED)) {
            ComPtr<IMFMediaType> format;
            if (FAILED(reader->GetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, &format)) ||
                FAILED(MFGetAttributeSize(format.Get(), MF_MT_FRAME_SIZE, &width, &height)) ||
                !width || !height || width > 3840 || height > 2160) return 3;
            UINT32 value = 0;
            if (SUCCEEDED(format->GetUINT32(MF_MT_DEFAULT_STRIDE, &value))) stride = static_cast<LONG>(value);
            else if (FAILED(MFGetStrideForBitmapInfoHeader(MFVideoFormat_RGB32.Data1, width, &stride))) return 3;
            gray.resize(static_cast<size_t>(width) * height);
        }
        const auto now = GetTickCount64();
        if (!sample || now - lastWritten < 180) continue;
        if (!WriteFrame(sample.Get(), width, height, stride, gray)) return 3;
        lastWritten = now;
    }
}

int Capture() {
    ComPtr<IMFAttributes> devices;
    if (FAILED(MFCreateAttributes(&devices, 1)) ||
        FAILED(devices->SetGUID(MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE, MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID))) return 3;
    CaptureDevices cameras;
    if (FAILED(MFEnumDeviceSources(devices.Get(), &cameras.items, &cameras.count))) return 3;
    if (cameras.count == 0) return 2;

    ComPtr<IMFAttributes> options;
    ComPtr<IMFMediaType> format;
    if (FAILED(MFCreateAttributes(&options, 1)) ||
        FAILED(options->SetUINT32(MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, TRUE)) ||
        FAILED(MFCreateMediaType(&format)) || FAILED(format->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video)) ||
        FAILED(format->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_RGB32))) return 3;

    for (UINT32 index = 0; index < cameras.count; ++index) {
        ComPtr<IMFMediaSource> source;
        if (FAILED(cameras.items[index]->ActivateObject(IID_PPV_ARGS(&source)))) continue;
        ComPtr<IMFSourceReader> reader;
        const bool opened = SUCCEEDED(MFCreateSourceReaderFromMediaSource(source.Get(), options.Get(), &reader)) &&
            SUCCEEDED(reader->SetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, nullptr, format.Get()));
        const int result = opened ? ReadFrames(reader.Get()) : 3;
        reader.Reset();
        source->Shutdown();
        cameras.items[index]->ShutdownObject();
        if (opened) return result;
    }
    return 3;
}
}

int ReadQrCamera() noexcept {
    if (_setmode(_fileno(stdout), _O_BINARY) == -1) return 3;
    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) return 3;
    int result = 3;
    if (SUCCEEDED(MFStartup(MF_VERSION))) {
        try { result = Capture(); } catch (...) {}
        MFShutdown();
    }
    CoUninitialize();
    return result;
}
