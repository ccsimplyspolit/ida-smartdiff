#pragma once

#include <smartdiff/core/config.hpp>
#include <smartdiff/core/model.hpp>

#include <functional>

namespace smartdiff {

struct MatchProgress {
    MatchStage       stage{MatchStage::DomainAnchor};
    std::size_t      matched_so_far{0};
    std::size_t      total_old_functions{0};
};

using MatchProgressCallback = std::function<bool(const MatchProgress&)>;

class CascadeMatcher {
public:
    explicit CascadeMatcher(SmartDiffConfig config = {});

    [[nodiscard]] DiffReport run(
        const BinarySnapshot& old_snap,
        const BinarySnapshot& new_snap,
        const MatchProgressCallback& on_progress = nullptr) const;

    // Score two individual functions across all structural + semantic dimensions
    [[nodiscard]] static double compute_composite_similarity(
        const FunctionRecord& a,
        const FunctionRecord& b);

private:
    SmartDiffConfig config_;
};

} // namespace smartdiff
