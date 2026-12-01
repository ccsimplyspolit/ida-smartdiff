#include <smartdiff/core/llm_advisor.hpp>
#include <smartdiff/core/ptn_signature.hpp>

#include <cstdlib>
#include <format>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#include <winhttp.h>
#endif

namespace smartdiff {

namespace {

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
        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
            std::string chunk(avail, '\0');
            DWORD read_bytes = 0;
            if (WinHttpReadData(hReq, chunk.data(), avail, &read_bytes)) {
                chunk.resize(read_bytes);
                response_body += chunk;
            } else {
                break;
            }
        }
        res.ok = !response_body.empty();
        res.summary = response_body;
        res.is_same_function = response_body.find("SAME") != std::string::npos &&
                               response_body.find("DIFFERENT") == std::string::npos;
        res.confidence = res.is_same_function ? 0.92 : 0.40;
    } else {
        res.error_message = "HTTP request to LLM endpoint failed.";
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
