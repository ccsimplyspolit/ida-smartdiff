#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace smartdiff {

struct VmpCfgBlockInfo {
    int block_id{0};
    std::uint64_t entry_handler{0};
    std::uint64_t entry_vip{0};
    std::size_t op_count{0};
    bool ends_with_ret{false};
    bool is_branch_point{false};
    bool is_alt_path{false};
    std::vector<int> succ_blocks;
    std::vector<std::string> mnemonics;
};

struct VmpCfgEdgeInfo {
    int from_block{-1};
    int to_block{-1};
    std::uint64_t from_handler{0};
    std::uint64_t to_handler{0};
    std::string kind;
};

struct VmpDevirtReport {
    std::uint64_t vmenter_va{0};
    std::uint64_t vmenter_rva{0};
    std::size_t classified{0};
    std::size_t unknown{0};
    std::size_t stream_ops{0};
    std::size_t branch_points_probed{0};
    std::size_t alt_paths_discovered{0};
    bool complete_ret{false};
    std::string rolling_key;
    std::string l4_summary;
    std::string cfg_pseudo_c;
    std::vector<VmpCfgBlockInfo> blocks;
    std::vector<VmpCfgEdgeInfo> edges;
    std::vector<std::string> op_summary_lines;
};

[[nodiscard]] bool parse_vmp_devirt_json(std::string_view json_text, VmpDevirtReport* out);
[[nodiscard]] std::string format_vmp_ida_comment(const VmpDevirtReport& r);
[[nodiscard]] std::string format_vmp_viewer_text(const VmpDevirtReport& r);

} // namespace smartdiff
