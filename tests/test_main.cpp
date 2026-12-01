#include "test_harness.hpp"

#include <chrono>
#include <iostream>

int main() {
    const auto& tests = smartdiff::testing::registry();
    std::cout << "[SmartDiff] Running " << tests.size() << " C++23 test suites...\n";

    std::size_t passed = 0;
    std::size_t failed = 0;

    for (const auto& tc : tests) {
        const auto t0 = std::chrono::steady_clock::now();
        try {
            tc.fn();
            const auto t1 = std::chrono::steady_clock::now();
            const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
            std::cout << "  [PASS] " << tc.name << " (" << ms << " ms)\n";
            ++passed;
        } catch (const std::exception& ex) {
            std::cerr << "  [FAIL] " << tc.name << " -> " << ex.what() << "\n";
            ++failed;
        }
    }

    std::cout << "[SmartDiff] Summary: " << passed << " passed, " << failed << " failed.\n";
    return failed == 0 ? 0 : 1;
}
