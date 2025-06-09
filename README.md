# 🔐 Vaulted - Anti-Censorship Content Vault

> 🛡️ **Decentralized content protection with fallback recovery mechanisms**

Vaulted is a Clarity smart contract that provides censorship-resistant content storage with multiple layers of access control and emergency recovery options. Perfect for storing sensitive documents, whistleblower content, or any information that needs protection from censorship.

## ✨ Features

- 🔒 **Encrypted Content Storage** - Store content with primary access keys
- 🔑 **Multiple Fallback Keys** - Up to 5 backup access methods
- 👥 **Guardian Network** - Trusted parties can help with emergency access
- 🚨 **Emergency Unlock** - Multi-signature recovery system
- 📊 **Access Logging** - Track all vault interactions
- 💰 **Pay-per-Store** - Simple fee structure for vault creation
- 🔄 **Ownership Transfer** - Transfer vault control to others

## 🚀 Quick Start

### Creating a Vault

```clarity
(contract-call? .vaulted create-vault
  "content-hash-here"
  "encrypted-content-data"
  "primary-access-key"
  (list "fallback-key-1" "fallback-key-2")
  (list 'SP1... 'SP2...)  ;; Guardian addresses
  "Vault metadata description"
)
```

### Accessing Content

```clarity
(contract-call? .vaulted access-vault u1 "your-access-key")
```

### Emergency Recovery

1. **Request Unlock** (as guardian):
```clarity
(contract-call? .vaulted request-emergency-unlock u1)
```

2. **Execute Unlock** (after delay + 3+ guardian requests):
```clarity
(contract-call? .vaulted execute-emergency-unlock u1)
```

## 🔧 Management Functions

### Lock/Unlock Vault
```clarity
(contract-call? .vaulted lock-vault u1)
```

### Update Metadata
```clarity
(contract-call? .vaulted update-vault-metadata u1 "New description")
```

### Transfer Ownership
```clarity
(contract-call? .vaulted transfer-vault-ownership u1 'SP-NEW-OWNER...)
```

## 📖 Read-Only Functions

- `get-vault` - Retrieve vault information
- `get-user-vaults` - List user's vaults
- `get-guardian-vaults` - List vaults you're guarding
- `get-vault-count` - Total vaults created
- `get-storage-fee` - Current storage cost

## 🛡️ Security Features

- **Multi-layer Access Control**: Primary keys + fallback keys + guardian recovery
- **Time-locked Recovery**: Emergency unlocks require waiting period
- **Consensus Mechanism**: 3+ guardians needed for emergency access
- **Access Auditing**: All interactions are logged on-chain
- **Owner Controls**: Lock vaults, update metadata, transfer ownership

## 💡 Use Cases

- 📰 **Journalism** - Protect sensitive sources and documents
- 🏛️ **Whistleblowing** - Secure leak storage with recovery options
- 📚 **Academic Research** - Preserve controversial or sensitive research
- 🎨 **Digital Art** - Anti-censorship creative content storage
- 📄 **Legal Documents** - Tamper-proof document preservation

## 🔐 Privacy & Security

- Content is encrypted before storage
- Only content hashes and encrypted data stored on-chain
- Multiple recovery mechanisms prevent single points of failure
- Guardian system provides social recovery without central authority

## 📊 Economics

- **Storage Fee**: Pay once to create a vault (configurable)
- **No Ongoing Costs**: Access your content anytime after creation
- **Guardian Incentives**: Guardians help maintain network security

## 🚨 Emergency Procedures

If you lose access to your vault:

1. Contact your designated guardians
2. Guardians submit unlock requests
3. Wait for the time delay period
4. Execute emergency unlock with guardian consensus
5. Regain access to your protected content

---

**⚠️ Important**: Always keep your access keys secure and choose trusted guardians. This system is designed for maximum censorship resistance and recovery options.
```

