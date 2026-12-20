// libFuzzer target for `hkdfguard decrypt`'s argument parser
// (tools/hkdfguard_cli.cpp ParseDecryptArgs; spec
// docs/specs/aead-sessions-v1.md section 15.1). The CLI is compiled into
// this target whole, without its wmain (HKDFGUARD_CLI_NO_WMAIN), and
// linked against the library's own sources like the C ABI targets. Each
// argument is an allocation of exactly its length. Built only with
// -DHKDFGUARD_BUILD_FUZZERS=ON.
//
// Input: the arguments after `hkdfguard decrypt`, separated by NUL bytes
// (at most 32). wmain's own step before the parser - refusing an argument
// that isn't valid UTF-16, then converting to UTF-8 - is not reached here:
// the parser sees arbitrary bytes, a superset of what wmain hands it.
//
// Properties, beyond "no crash":
//   - The parser returns Run or Help, or throws CliError: nothing else.
//   - Whether it runs, asks for help or refuses agrees with an independent
//     restatement of section 15.1's rules (every flag at most once, no value
//     starting with '-', one value source, at most one output mode, the
//     algorithm and purpose names, the AAD's three forms, the required
//     flags); on Run, so does every field it fills, the AAD included.
//   - A refusal's message never contains the --value given.
//
// Seeds: tests/fuzz/Make-AbiSeeds.ps1, from the spec's vectors' cli cases.
#define HKDFGUARD_CLI_NO_WMAIN
// fuzz_abi.h needs std::min and std::max: windows.h's macros must not exist.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <map>
#if defined(_MSC_VER) && !defined(__clang__)
// The tool's other subcommands are compiled in, unreferenced.
#pragma warning(disable : 4505)
#endif
// Deliberate: the parser is compiled in whole, without its wmain
// (HKDFGUARD_CLI_NO_WMAIN), so its internal functions are reachable.
#include "../../tools/hkdfguard_cli.cpp" // NOLINT(bugprone-suspicious-include)

#include "fuzz_abi.h"

namespace {

using fuzz::Fail;

enum class Outcome { Run, Help, Refused };

// What section 15.1 says the arguments mean, worked out independently of
// ParseDecryptArgs.
struct Model {
    Outcome outcome = Outcome::Refused;
    std::string key_file;
    std::string service;
    int algorithm = 0;
    ValueSource source = ValueSource::Argument;
    std::string value;
    std::vector<uint8_t> aad;
    DecryptOutput output = DecryptOutput::Text;
};

std::optional<std::vector<uint8_t>> Hex(const std::string& text) {
    if (text.size() % 2 != 0) return std::nullopt;
    std::vector<uint8_t> out;
    for (size_t i = 0; i < text.size(); i += 2) {
        const std::string pair = text.substr(i, 2);
        if (pair.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) return std::nullopt;
        out.push_back(static_cast<uint8_t>(std::stoul(pair, nullptr, 16)));
    }
    return out;
}

Model Expect(const std::vector<std::string>& args) {
    Model m;
    std::map<std::string, std::string> once; // a flag's long name -> its value
    std::optional<ValueSource> source;
    std::optional<DecryptOutput> output;
    const std::map<std::string, std::string> long_name = {
        {"--key-file-path", "--key-file-path"}, {"-kf", "--key-file-path"}, {"--service-name", "--service-name"},
        {"-sn", "--service-name"},             {"--secret-name", "--secret-name"}, {"-sid", "--secret-name"},
        {"--algorithm", "--algorithm"},        {"-alg", "--algorithm"},       {"--purpose", "--purpose"},
        {"--value", "--value"},                {"-v", "--value"},             {"--value-file", "--value-file"},
        {"--aad-hex", "--aad-hex"},
    };
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "--help" || arg == "-h") {
            m.outcome = Outcome::Help;
            return m;
        }
        if (arg == "--value-stdin" || arg == "--raw" || arg == "--base64") {
            if (arg == "--value-stdin") {
                if (source) return m;
                source = ValueSource::Stdin;
            } else {
                if (output) return m;
                output = arg == "--raw" ? DecryptOutput::Raw : DecryptOutput::Base64;
            }
            continue;
        }
        const auto flag = long_name.find(arg);
        if (flag == long_name.end()) return m; // unknown, or another command's
        const std::string& name = flag->second;
        if (i + 1 >= args.size()) return m;
        const std::string& value = args[++i];
        if (!value.empty() && value.front() == '-') return m;
        if (value.empty() && name != "--aad-hex") return m;
        if (name == "--algorithm" && value != "aesgcm256" && value != "chachapoly") return m;
        if (name == "--purpose" && value != "configuration" && value != "cache" && value != "none") return m;
        if (name == "--value" || name == "--value-file") {
            if (source) return m;
            source = name == "--value" ? ValueSource::Argument : ValueSource::File;
            m.value = value;
            continue;
        }
        if (!once.emplace(name, value).second) return m;
    }
    const auto has = [&](const char* name) { return once.contains(name); };
    if (!has("--key-file-path") || !has("--service-name") || !has("--algorithm") || !source) return m;
    if (has("--aad-hex")) {
        if (has("--secret-name") || has("--purpose")) return m;
        const auto bytes = Hex(once["--aad-hex"]);
        if (!bytes) return m;
        m.aad = *bytes;
    } else if (has("--purpose") && once["--purpose"] == "none") {
        if (has("--secret-name")) return m;
    } else if (!has("--secret-name")) {
        return m;
    } else {
        const std::string prefix = has("--purpose") && once["--purpose"] == "cache" ? "HkdfGuard.Cache:"
                                                                                       : "HkdfGuard.EncryptedConfiguration:";
        m.aad.assign(prefix.begin(), prefix.end());
        for (const char c : once["--secret-name"]) {
            m.aad.push_back(static_cast<uint8_t>(c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c));
        }
    }
    m.outcome = Outcome::Run;
    m.key_file = once["--key-file-path"];
    m.service = once["--service-name"];
    m.algorithm = once["--algorithm"] == "aesgcm256" ? HKDFGUARD_AEAD_AES_256_GCM : HKDFGUARD_AEAD_CHACHA20_POLY1305;
    m.source = *source;
    m.output = output.value_or(DecryptOutput::Text);
    return m;
}

const char* Name(Outcome o) {
    switch (o) {
        case Outcome::Run: return "run";
        case Outcome::Help: return "help";
        default: return "refuse";
    }
}

// Runs ParseDecryptArgs on argv as wmain builds it: the program, the
// subcommand, the arguments, each a NUL-terminated string in its own exact
// allocation. A refusal's message is returned in `message`.
Outcome Parse(const std::vector<std::string>& args, DecryptArgs& parsed, std::string& message) {
    std::vector<fuzz::Exact> storage;
    storage.reserve(args.size() + 2);
    storage.push_back(fuzz::CString("hkdfguard"));
    storage.push_back(fuzz::CString("decrypt"));
    for (const std::string& a : args) storage.push_back(fuzz::CString(a));
    std::vector<char*> argv;
    argv.reserve(storage.size() + 1);
    for (const fuzz::Exact& e : storage) argv.push_back(reinterpret_cast<char*>(e.data()));
    argv.push_back(nullptr);

    try {
        return ParseDecryptArgs(static_cast<int>(storage.size()), argv.data(), parsed) == ParseOutcome::Help ? Outcome::Help
                                                                                                             : Outcome::Run;
    } catch (const CliError& e) {
        message = e.message;
    } catch (...) {
        Fail("cli decrypt: the parser threw something other than CliError");
    }
    return Outcome::Refused;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::vector<std::string> args;
    std::string current;
    for (size_t i = 0; i < size && args.size() < 32; ++i) {
        if (data[i] == 0) {
            args.push_back(current);
            current.clear();
        } else {
            current.push_back(static_cast<char>(data[i]));
        }
    }
    if (args.size() < 32 && (size == 0 || data[size - 1] != 0)) args.push_back(current);
    if (size == 0) args.clear();

    const Model expected = Expect(args);
    DecryptArgs parsed;
    std::string message;
    const Outcome got = Parse(args, parsed, message);

    FUZZ_CHECK(got == expected.outcome, "cli decrypt: the parser chose %s, the rules say %s", Name(got), Name(expected.outcome));
    if (got == Outcome::Refused && expected.value.size() >= 6) {
        // Only a value that appears nowhere else could be echoed by mistake.
        size_t seen = 0;
        for (const std::string& a : args) seen += a.find(expected.value) != std::string::npos ? 1 : 0;
        if (seen == 1) {
            // Parse again with the value replaced by a string of the same
            // length that differs from it at every position. A message that
            // echoed the value would then differ; an identical message did
            // not echo it. A plain substring search would also flag a value
            // that happens to occur in the parser's own wording, such as
            // "hapoly" in "`chachapoly`".
            std::string other(expected.value.size(), 'Z');
            for (size_t i = 0; i < other.size(); ++i) {
                if (expected.value[i] == 'Z') other[i] = 'Y';
            }
            std::vector<std::string> substituted = args;
            for (std::string& a : substituted) {
                if (a == expected.value) a = other;
            }
            DecryptArgs ignored;
            std::string again;
            FUZZ_CHECK(Parse(substituted, ignored, again) == Outcome::Refused,
                       "cli decrypt: replacing the --value changed the outcome");
            FUZZ_CHECK(again == message, "cli decrypt: a refusal echoed the --value");
        }
    }
    if (got != Outcome::Run) return 0;
    FUZZ_CHECK(parsed.keyFilePath == expected.key_file, "cli decrypt: --key-file-path parsed differently");
    FUZZ_CHECK(parsed.serviceName == expected.service, "cli decrypt: --service-name parsed differently");
    FUZZ_CHECK(parsed.algorithm == expected.algorithm, "cli decrypt: --algorithm %d, the rules say %d", parsed.algorithm,
               expected.algorithm);
    FUZZ_CHECK(parsed.valueSource == expected.source && parsed.value == expected.value, "cli decrypt: the value source differs");
    FUZZ_CHECK(parsed.output == expected.output, "cli decrypt: the output mode differs");
    FUZZ_CHECK(parsed.aad == expected.aad, "cli decrypt: the AAD differs (%zu bytes, the rules say %zu)", parsed.aad.size(),
               expected.aad.size());
    return 0;
}
