#pragma once

#include <windows.h>
#include <ncrypt.h>

#include <optional>
#include <string>
#include <vector>

namespace hkdfguard {

    // Optional default local groups, applied only if they exist.
    inline constexpr wchar_t kHkdfGuardAdminsGroup[] =
        L"HkdfGuardAdmins";

    inline constexpr wchar_t kHkdfGuardUsersGroup[] =
        L"HkdfGuardUsers";

    // The local group whose members deploy key files (see SecurityModel in
    // policy.h). Like the two above it is honored only if it exists, is a
    // group, and is in this machine's own SAM. The MSI creates it.
    inline constexpr wchar_t kHkdfGuardDeployersGroup[] =
        L"HkdfGuardDeployers";

    // Whether `domain` - a ReferencedDomainName as reported by
    // LookupAccountName/LookupAccountSid - is one this host's KEK protection
    // treats as local: this machine's own NetBIOS computer name, "BUILTIN",
    // "NT AUTHORITY" or "NT SERVICE" (case-insensitive). Anything else - a
    // real domain's name, or the empty domain that well-known SIDs such as
    // Everyone report - is not. Exposed for tests.
    bool IsHostLocalAccountDomain(
        const std::wstring& domain);

    // Whether `sid` is a principal that must never be granted key use or
    // key-file read access: one that is effectively "everybody" on this host
    // (Everyone, Authenticated Users, BUILTIN\Users, Local account, the
    // logon-type and authentication-package groups, NT SERVICE\ALL SERVICES,
    // IIS's shared identities, ...) or a domain's "Domain Users"/"None"
    // group. key_acl.cpp holds the full list. Throws HkdfGuardError
    // (HKDFGUARD_ERR_PROVIDER_ERROR) only if a built-in SID can't be built.
    bool IsOverBroadSid(
        PSID sid);

    // Resolves and vets every key-use principal in `groups` (as read from
    // machine policy by policy.h's LoadKeyUseGroupsPolicy: group names or
    // "S-1-..." SID strings) without touching any key. Each must resolve,
    // must be a group (SidTypeGroup / SidTypeAlias / SidTypeWellKnownGroup -
    // never a user or computer account), must not be an over-broad
    // principal (Everyone, Authenticated Users, BUILTIN\Users,
    // BUILTIN\Guests, Anonymous, the NULL SID, Local account, This
    // Organization, NT SERVICE\ALL SERVICES, LOCAL, CONSOLE LOGON, or the
    // logon-type groups INTERACTIVE/NETWORK/BATCH/SERVICE/REMOTE INTERACTIVE
    // LOGON), and must be host-local (see IsHostLocalAccountDomain): this protection is host-specific, so domain
    // groups are refused even on a domain-joined machine, however the entry
    // was spelled. Throws HkdfGuardError(HKDFGUARD_ERR_WIN_GROUP_INVALID) on the
    // first entry that fails. CreateKek calls this before it opens the key
    // store at all, so a bad policy never results in a half-created key.
    void ValidateKeyUseGroups(
        const std::vector<std::wstring>& groups);

    // Applies the complete HKDFGuard ACL policy to a newly-created KEK.
    //
    // Full Control:
    //   SYSTEM
    //   BUILTIN\Administrators
    //   HkdfGuardAdmins (if present, a group, and in this host's own SAM)
    //
    // Key Use / Unwrap:
    //   HkdfGuardUsers (if present, a group, and in this host's own SAM)
    //   HkdfGuardDeployers (likewise) - deployers wrap, so they need key use
    //   additionalGroups - each vetted exactly as ValidateKeyUseGroups does
    //     (CreateKek passes KeyUseGroups and DeployerGroups together)
    //
    // Throws HkdfGuardError on failure.
    void ApplyKeyAcl(
        NCRYPT_KEY_HANDLE key,
        const std::vector<std::wstring>& additionalGroups);

    // Checks an *already-existing* KEK's ACL against the invariants every KEK
    // this library creates satisfies regardless of the KeyUseGroups policy in
    // force when it was made: a real (non-NULL) DACL is present, SYSTEM and
    // BUILTIN\Administrators are on it, and it grants nothing - at any access
    // level - to an over-broad principal (the same list ValidateKeyUseGroups
    // refuses: Everyone, Authenticated Users, BUILTIN\Users, ...).
    //
    // Deliberately does NOT compare against the *current* KeyUseGroups
    // policy: the ACL is applied only at creation, and a later policy change
    // leaving an existing KEK untouched is documented, intended behavior (see
    // hkdfguard_create_kek in hkdfguard.h). This catches a pre-planted or
    // later-widened key, not policy drift.
    //
    // Throws HkdfGuardError(HKDFGUARD_ERR_KEK_INVALID) on a violation, or
    // HKDFGUARD_ERR_KEK_ACCESS_DENIED if the caller can't read the ACL at all.
    void VerifyExistingKeyAcl(
        NCRYPT_KEY_HANDLE key);

    // VerifyExistingKeyAcl's checks on a DACL already in hand, so the walk
    // can be fuzzed on its own (tests/fuzz/fuzz_kek_dacl.cpp). A NULL `acl`
    // (no DACL) fails too. Throws HkdfGuardError(HKDFGUARD_ERR_KEK_INVALID)
    // on a violation.
    void VerifyExistingKekDacl(
        PACL acl);

    // The principals ApplyKeyAcl grants, as SIDs: full control (SYSTEM,
    // Administrators, HkdfGuardAdmins if present) and key use
    // (HkdfGuardUsers and HkdfGuardDeployers if present, then each of
    // `additionalGroups`, vetted as ValidateKeyUseGroups vets them). Throws
    // as ApplyKeyAcl does for a bad entry.
    struct KekPrincipals {
        std::vector<std::vector<BYTE>> fullControl;
        std::vector<std::vector<BYTE>> keyUse;
    };
    KekPrincipals ExpectedKekPrincipals(
        const std::vector<std::wstring> &additionalGroups);

    // What the providers store for the rights ApplyKeyAcl grants a key-use
    // principal (GENERIC_READ): the Software KSP keeps the generic bit and
    // adds the mapped rights (0x80120089), the Platform Crypto Provider
    // stores the mapped rights only (0x120089, "FR"). Seen on both,
    // remediation KEK-7. A key-use ACE may hold these bits and no others.
    inline constexpr ACCESS_MASK kKekUseStoredAccess =
        GENERIC_READ | READ_CONTROL | SYNCHRONIZE | 0x0001 /* read data */ | 0x0008 /* read EA */ |
        0x0080 /* read attributes */;

    // VerifyKeyAcl's checks on a freshly created key's DACL, fuzzed alongside
    // VerifyExistingKekDacl: exactly the ACL ApplyKeyAcl wrote, as the
    // provider stored it (remediation KEK-7). Every principal
    // ExpectedKekPrincipals names is present, and the DACL holds nothing
    // else: only plain allow ACEs, with no inheritance flags, each naming
    // one of those principals, and a key-use principal's granting no more
    // than kKekUseStoredAccess. Whether the DACL is marked protected is not
    // checked: a key's descriptor inherits from nothing, and the Software
    // KSP doesn't keep the bit. A NULL `acl` fails too. Throws
    // HkdfGuardError(HKDFGUARD_ERR_PROVIDER_ERROR), as VerifyKeyAcl does.
    void VerifyKekDaclGrants(
        PACL acl,
        const std::vector<std::wstring> &additionalGroups);

    // Verifies that the expected principals exist on the key ACL.
    //
    // Intended to be called when opening a KEK to ensure the key
    // still conforms to HKDFGuard authorization requirements.
    //
    // Throws HkdfGuardError on verification failure.
    void VerifyKeyAcl(
        NCRYPT_KEY_HANDLE key,
        const std::vector<std::wstring>& additionalGroups);

    // The principals the production security model trusts with key files
    // (see SecurityModel in policy.h), in two tiers.
    struct DeployerPrincipals {
        // The SID of HkdfGuardDeployers (if present - see the constant
        // above) and of each DeployerGroups entry, each vetted exactly as
        // ValidateKeyUseGroups vets a key-use entry. Windows grants a
        // group's ACE to every token that carries the group, members of a
        // nested group included, so a group SID is trusted only to create
        // files and folders in a key folder: never to own a key file or a
        // folder above one, nor to hold any other write-type right on them.
        std::vector<std::vector<BYTE>> groups;
        // The SID of each *direct* member of those groups that is a single
        // account: a user account, or one service's own NT SERVICE SID
        // (which Windows reports as a well-known group). Also a deployer
        // group that is itself one service's SID. Trusted to own and write
        // key files and their folders.
        std::vector<std::vector<BYTE>> members;
    };

    // Resolves the deployer groups. A group nested inside a deployer group
    // - local, domain or well-known (Authenticated Users, Domain Users,
    // ...) - contributes no members, and nothing over-broad is ever
    // trusted. Members are read from this machine's group database
    // (NetLocalGroupGetMembers, level 1); resolving a domain member's
    // account type asks its domain controller over LSA, and a member whose
    // type can't be determined is not trusted. HkdfGuardDeployers is looked
    // up as <COMPUTERNAME>\HkdfGuardDeployers, so a machine without the
    // group never asks a domain controller for it. A well-known deployer
    // group (an NT SERVICE or NT AUTHORITY principal) has no enumerable
    // members.
    // Throws HkdfGuardError(HKDFGUARD_ERR_WIN_GROUP_INVALID) for an entry
    // that fails vetting, or a group whose members can't be read.
    DeployerPrincipals ResolveDeployerPrincipals(
        const std::vector<std::wstring>& deployerGroups);

    // The SID of the local group HkdfGuardDeployers, looked up as
    // <COMPUTERNAME>\HkdfGuardDeployers exactly as ResolveDeployerPrincipals
    // looks it up: a group in this machine's own SAM, or nothing. std::nullopt
    // if there is no such group. Never throws.
    std::optional<std::vector<BYTE>> FindHkdfGuardDeployersSid();

}