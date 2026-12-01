#include <cstdint>
#include <cstring>

struct PacketContextV1 {
    std::uint32_t magic;
    std::uint32_t flags;
    std::uint64_t sequence_id;
    std::uint32_t payload_len;
    std::uint32_t checksum;
};

class ITelemetrySink {
public:
    virtual ~ITelemetrySink() = default;
    virtual int emit_frame(PacketContextV1* ctx, const std::uint8_t* buf) = 0;
};

class CrcTelemetrySink : public ITelemetrySink {
public:
    __declspec(noinline) std::uint32_t compute_crc32(const std::uint8_t* data, std::uint32_t len) {
        std::uint32_t crc = 0xFFFFFFFFU;
        for (std::uint32_t i = 0; i < len; ++i) {
            crc ^= data[i];
            for (int b = 0; b < 8; ++b) {
                crc = (crc >> 1) ^ (0xEDB88320U & (~(crc & 1U) + 1U));
            }
        }
        return ~crc;
    }

    int emit_frame(PacketContextV1* ctx, const std::uint8_t* buf) override {
        if (!ctx || !buf || ctx->magic != 0x53444631U) return -1;
        ctx->checksum = compute_crc32(buf, ctx->payload_len);
        ctx->sequence_id += 1;
        return static_cast<int>(ctx->checksum & 0x7FFFFFFFU);
    }
};

extern "C" __declspec(dllexport) int ProcessTelemetryPacket(PacketContextV1* ctx, const std::uint8_t* payload) {
    static CrcTelemetrySink s_sink;
    return s_sink.emit_frame(ctx, payload);
}
