#include <smartdiff/core/llm_advisor.hpp>
#include <smartdiff/core/ptn_signature.hpp>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <format>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#include <winhttp.h>
#endif

namespace smartdiff {

namespace {

constexpr std::size_t kMaxLlmResponseBytes = 256U * 1024U;

std::string to_upper_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return out;
}

std::string escape_json_str(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 32);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (static_cast<unsigned char>(c) >= 0x20U) out.push_back(c);
                break;
        }
    }
    return out;
}

#ifdef _WIN32
std::wstring utf8_to_wide(std::string_view s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}
#endif

} // namespace

std::string LlmAdvisor::build_diff_prompt(
    const FunctionRecord& old_fn,
    const FunctionRecord& new_fn,
    const FunctionMatch& candidate_match) {
    const std::string old_ptn = old_fn.ptn_summary.empty() ? build_ptn_summary(old_fn) : old_fn.ptn_summary;
    const std::string new_ptn = new_fn.ptn_summary.empty() ? build_ptn_summary(new_fn) : new_fn.ptn_summary;

    return std::format(
        "You are a rigorous binary differential analyst. Determine whether OLD_FUNCTION and NEW_FUNCTION "
        "represent the same underlying source function across two builds, and summarize exact semantic or "
        "struct-offset changes.\n\n"
        " Heuristic Match Stage: {} (score={:.2f}, delta={})\n\n"
        "=== OLD_FUNCTION ({} @ 0x{:X}) ===\n"
        "{}\n"
        "Prototype: {}\n"
        "Pseudocode:\n{}\n\n"
        "=== NEW_FUNCTION ({} @ 0x{:X}) ===\n"
        "{}\n"
        "Pseudocode:\n{}\n\n"
        "Reply concisely with: VERDICT (SAME / DIFFERENT), CONFIDENCE (0.0-1.0), and KEY_CHANGES.",
        stage_name(candidate_match.stage),
        candidate_match.score,
        candidate_match.structural_delta,
        old_fn.name,
        old_fn.rva,
        old_ptn,
        old_fn.prototype_decl,
        old_fn.pseudocode_text.empty() ? "<not decompiled>" : old_fn.pseudocode_text.substr(0, 4000),
        new_fn.name,
        new_fn.rva,
        new_ptn,
        new_fn.pseudocode_text.empty() ? "<not decompiled>" : new_fn.pseudocode_text.substr(0, 4000));
}

bool LlmAdvisor::parse_verdict_text(std::string_view response_body, LlmDiffVerdict* out) {
    if (!out || response_body.empty()) return false;
    const std::string upper = to_upper_ascii(response_body);

    const bool has_verdict_same =
        upper.find("VERDICT: SAME") != std::string::npos ||
        upper.find("VERDICT:** SAME") != std::string::npos ||
        upper.find("VERDICT: **SAME") != std::string::npos ||
        upper.find("VERDICT**: SAME") != std::string::npos ||
        upper.find("\"VERDICT\":\"SAME\"") != std::string::npos ||
        upper.find("\"VERDICT\": \"SAME\"") != std::string::npos;
    const bool has_verdict_diff =
        upper.find("VERDICT: DIFFERENT") != std::string::npos ||
        upper.find("VERDICT:** DIFFERENT") != std::string::npos ||
        upper.find("VERDICT: **DIFFERENT") != std::string::npos ||
        upper.find("VERDICT**: DIFFERENT") != std::string::npos ||
        upper.find("\"VERDICT\":\"DIFFERENT\"") != std::string::npos ||
        upper.find("\"VERDICT\": \"DIFFERENT\"") != std::string::npos;

    out->summary = std::string(response_body);
    if (has_verdict_diff) {
        out->is_same_function = false;
        out->confidence = 0.25;
        return true;
    }
    if (has_verdict_same) {
        out->is_same_function = true;
        out->confidence = 0.90;
        return true;
    }
    // Reject ambiguous responses rather than falsely matching phrases like "NOT the SAME"
    out->is_same_function = false;
    out->confidence = 0.0;
    return false;
}

LlmDiffVerdict LlmAdvisor::query_endpoint(
    const SmartDiffConfig& config,
    const FunctionRecord& old_fn,
    const FunctionRecord& new_fn,
    const FunctionMatch& candidate_match) {
    LlmDiffVerdict res{};
    if (!config.llm_enabled || config.llm_endpoint_url.empty()) {
        res.error_message = "LLM advisor is disabled in SmartDiff configuration.";
        return res;
    }

#ifdef _WIN32
    const char* api_key = config.llm_api_key_env.empty() ? nullptr : std::getenv(config.llm_api_key_env.c_str());
    const std::wstring wide_url = utf8_to_wide(config.llm_endpoint_url);

    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {};
    wchar_t path[1024] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 1023;
    if (!WinHttpCrackUrl(wide_url.c_str(), static_cast<DWORD>(wide_url.size()), 0, &uc)) {
        res.error_message = "Invalid LLM endpoint URL.";
        return res;
    }

    const std::wstring host_w(host);
    const bool is_loopback = (host_w == L"localhost" || host_w == L"127.0.0.1" || host_w == L"::1");
    if (uc.nScheme != INTERNET_SCHEME_HTTPS && !(uc.nScheme == INTERNET_SCHEME_HTTP && is_loopback)) {
        res.error_message = "Refusing insecure non-HTTPS remote LLM endpoint (HTTPS required for non-localhost URLs).";
        return res;
    }

    const std::string prompt = build_diff_prompt(old_fn, new_fn, candidate_match);
    const std::string body = std::format(
        "{{\"model\":\"{}\",\"temperature\":0.1,\"messages\":[{{\"role\":\"user\",\"content\":\"{}\"}}]}}",
        escape_json_str(config.llm_model),
        escape_json_str(prompt));

    HINTERNET hSession = WinHttpOpen(L"SmartDiff/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        res.error_message = "WinHttpOpen failed.";
        return res;
    }
    // Bound network latency so synchronous review queries cannot freeze the IDA UI indefinitely.
    WinHttpSetTimeouts(hSession, 5000, 5000, 10000, 15000);

    HINTERNET hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    const DWORD req_flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hReq = hConnect
        ? WinHttpOpenRequest(hConnect, L"POST", path, nullptr, WINHTTP_NO_REFERER,
                             WINHTTP_DEFAULT_ACCEPT_TYPES, req_flags)
        : nullptr;

    if (!hReq) {
        if (hConnect) WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        res.error_message = "WinHttpOpenRequest failed.";
        return res;
    }

    std::wstring headers = L"Content-Type: application/json\r\n";
    if (api_key && *api_key) {
        headers += L"Authorization: Bearer " + utf8_to_wide(api_key) + L"\r\n";
    }

    const BOOL sent = WinHttpSendRequest(
        hReq, headers.c_str(), static_cast<DWORD>(headers.size()),
        const_cast<char*>(body.data()), static_cast<DWORD>(body.size()),
        static_cast<DWORD>(body.size()), 0);

    std::string response_body;
    if (sent && WinHttpReceiveResponse(hReq, nullptr)) {
        DWORD status_code = 0;
        DWORD status_sz = sizeof(status_code);
        const bool got_status = WinHttpQueryHeaders(
            hReq,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &status_code,
            &status_sz,
            WINHTTP_NO_HEADER_INDEX) != FALSE;

        DWORD avail = 0;
        while (response_body.size() < kMaxLlmResponseBytes &&
               WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
            const DWORD to_read = static_cast<DWORD>(
                std::min<std::size_t>(avail, kMaxLlmResponseBytes - response_body.size()));
            std::string chunk(to_read, '\0');
            DWORD read_bytes = 0;
            if (WinHttpReadData(hReq, chunk.data(), to_read, &read_bytes) && read_bytes > 0) {
                chunk.resize(read_bytes);
                response_body += chunk;
            } else {
                break;
            }
        }

        if (!got_status || status_code < 200 || status_code >= 300) {
            res.error_message = std::format("LLM endpoint returned HTTP {}.", status_code);
        } else if (response_body.empty()) {
            res.error_message = "LLM endpoint returned an empty response body.";
        } else {
            res.ok = true;
            (void)parse_verdict_text(response_body, &res);
        }
    } else {
        res.error_message = "HTTP request to LLM endpoint failed or timed out.";
    }

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
#else
    (void)old_fn;
    (void)new_fn;
    (void)candidate_match;
    res.error_message = "WinHTTP transport only enabled on Windows build.";
#endif
    return res;
}

} // namespace smartdiff
