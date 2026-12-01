#pragma once

#include <cmath>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace smartdiff::testing {

struct TestCase {
    std::string           name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> tests;
    return tests;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> fn) {
        registry().push_back(TestCase{name, std::move(fn)});
    }
};

} // namespace smartdiff::testing

#define SD_TEST(name)                                                              \
    static void test_fn_##name();                                                  \
    static ::smartdiff::testing::Registrar reg_##name(#name, &test_fn_##name);     \
    static void test_fn_##name()

#define SD_ASSERT(cond)                                                            \
    do {                                                                           \
        if (!(cond)) {                                                             \
            throw std::runtime_error(std::string("Assertion failed at ") +         \
                                     __FILE__ + ":" + std::to_string(__LINE__) +   \
                                     ": " #cond);                                  \
        }                                                                          \
    } while (false)

#define SD_ASSERT_NEAR(a, b, eps)                                                  \
    do {                                                                           \
        if (std::abs(static_cast<double>(a) - static_cast<double>(b)) > (eps)) {   \
            throw std::runtime_error(std::string("Near assertion failed at ") +    \
                                     __FILE__ + ":" + std::to_string(__LINE__));   \
        }                                                                          \
    } while (false)
