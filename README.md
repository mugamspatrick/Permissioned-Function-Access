# 🔐 Permissioned Function Access

A comprehensive Clarity smart contract demonstrating role-based access control and function permissions on the Stacks blockchain.

## 🎯 Overview

This MVP demonstrates how to implement robust access control patterns in Clarity smart contracts. It features a hierarchical permission system with three distinct roles, each with specific capabilities and restrictions.

## 🏗️ Architecture

### 👥 Role Hierarchy
- **👑 Admin**: Full system control, can manage all roles and system settings
- **🛡️ Moderator**: Content management, user profile administration, data operations
- **👤 User**: Basic profile management and data access

### 🔑 Key Features
- ✅ Role-based access control with hierarchical permissions
- 🔄 Dynamic role assignment and revocation
- 👤 User profile management system
- 🗄️ Protected data storage with role-based access
- ⚙️ System configuration management
- 📊 User statistics and analytics
- 🚨 Emergency system controls
- 🤝 Multi-signature authorization for critical operations
- 📋 Comprehensive activity logging & audit trail system

## 🚀 Getting Started

### Prerequisites
- [Clarinet](https://github.com/hirosystems/clarinet) installed
- Basic understanding of Clarity smart contracts

### Installation

```bash
# Clone the repository
git clone <repository-url>
cd permissioned-function-access

# Check contract syntax
clarinet check

# Run tests
clarinet test

# Start development console
clarinet console
```

## 📋 Usage Guide

### 🏁 Contract Initialization

```clarity
;; Initialize the contract (only contract owner)
(contract-call? .permissioned-function-access initialize-contract)
```

### 👥 Role Management

#### Assign Roles
```clarity
;; Assign admin role (only contract owner)
(contract-call? .permissioned-function-access assign-role 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM ROLE_ADMIN)

;; Assign moderator role (admin or contract owner)
(contract-call? .permissioned-function-access assign-role 'ST1SJ3DTE5DN7X54YDH5D64R3BCB6A2AG2ZQ8YPD5 ROLE_MODERATOR)

;; Assign user role (moderator, admin, or contract owner)
(contract-call? .permissioned-function-access assign-role 'ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG ROLE_USER)
```

#### Bulk Role Assignment
```clarity
;; Assign multiple users to the same role
(contract-call? .permissioned-function-access bulk-assign-roles 
  (list 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM 'ST1SJ3DTE5DN7X54YDH5D64R3BCB6A2AG2ZQ8YPD5) 
  ROLE_USER)
```

#### Revoke Roles
```clarity
;; Revoke user role (admin or contract owner)
(contract-call? .permissioned-function-access revoke-role 'ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG)
```

### 👤 User Profile Management

#### Create Profile
```clarity
;; Create user profile (requires user role or higher)
(contract-call? .permissioned-function-access create-user-profile "john_doe" "john@example.com")
```

#### Update Profile
```clarity
;; Update existing profile
(contract-call? .permissioned-function-access update-user-profile "john_doe_updated" "john.doe@example.com")
```

#### Deactivate Profile
```clarity
;; Deactivate user profile (requires moderator role or higher)
(contract-call? .permissioned-function-access deactivate-user-profile 'ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG)
```

### 🗄️ Protected Data Management

#### Store Data
```clarity
;; Store protected data (requires moderator role or higher)
(contract-call? .permissioned-function-access store-protected-data "api-key" "secret-value-123")
```

#### Delete Data
```clarity
;; Delete protected data (requires admin role or higher)
(contract-call? .permissioned-function-access delete-protected-data "api-key")
```

### ⚙️ System Management

#### System Settings
```clarity
;; Update system settings (requires admin role)
(contract-call? .permissioned-function-access update-system-setting "max-users" "1000")
```

#### System Control
```clarity
;; Pause system (admin only)
(contract-call? .permissioned-function-access pause-system)

;; Unpause system (admin only)
(contract-call? .permissioned-function-access unpause-system)

;; Emergency reset (contract owner only)
(contract-call? .permissioned-function-access emergency-reset)
```

### 🤝 Multi-signature Operations

#### Create Proposals
```clarity
;; Create proposal for critical operations (admin role required)
(contract-call? .permissioned-function-access create-proposal "emergency-reset" 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM "System reset proposal")
```

#### Vote on Proposals
```clarity
;; Vote to approve a proposal
(contract-call? .permissioned-function-access vote-on-proposal u1 true)

;; Vote to reject a proposal
(contract-call? .permissioned-function-access vote-on-proposal u1 false)
```

#### Execute Proposals
```clarity
;; Execute proposal once threshold is met
(contract-call? .permissioned-function-access execute-proposal u1)
```

#### Multi-sig Configuration
```clarity
;; Set approval threshold (contract owner only)
(contract-call? .permissioned-function-access set-multisig-threshold u3)
```

### 📋 Activity Logging & Audit Trail

The contract automatically logs all critical operations for compliance, forensics, and transparency.

#### Query Activity Logs
```clarity
;; Get specific log entry
(contract-call? .permissioned-function-access get-activity-log u1)

;; Get recent logs (last 10 entries) - moderator role required
(contract-call? .permissioned-function-access get-recent-logs u10)

;; Get total number of logged activities
(contract-call? .permissioned-function-access get-total-logs)
```

#### Automatically Logged Events
- ✅ **Role Management**: All role assignments and revocations
- ✅ **System Control**: Pause/unpause operations
- ✅ **Profile Changes**: User profile modifications
- ✅ **Data Operations**: Protected data storage and deletion
- ✅ **Governance**: Multi-sig proposal lifecycle

#### Log Entry Structure
Each log entry contains:
- **Actor**: Principal who performed the action
- **Event Type**: Category of the activity
- **Target**: Principal affected by the action
- **Block Height**: When the event occurred
- **Description**: Human-readable event description

### 📊 Data Queries

#### Role Information
```clarity
;; Get user role
(contract-call? .permissioned-function-access get-user-role 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM)

;; Get role name
(contract-call? .permissioned-function-access get-role-name u1)

;; Check permissions
(contract-call? .permissioned-function-access check-permission 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM u2)
```

#### System Statistics
```clarity
;; Get user statistics (moderator role required)
(contract-call? .permissioned-function-access get-user-stats)

;; Get total users
(contract-call? .permissioned-function-access get-total-users)

;; Check system status
(contract-call? .permissioned-function-access is-system-paused)

;; Get proposal details
(contract-call? .permissioned-function-access get-proposal u1)

;; Check proposal status
(contract-call? .permissioned-function-access get-proposal-status u1)

;; Get multi-sig threshold
(contract-call? .permissioned-function-access get-multisig-threshold)

;; Get activity log by ID
(contract-call? .permissioned-function-access get-activity-log u1)

;; Get recent logs (moderator role required)
(contract-call? .permissioned-function-access get-recent-logs u10)

;; Get total log count
(contract-call? .permissioned-function-access get-total-logs)
```

## 🔧 Constants & Error Codes

### Role Constants
- `ROLE_ADMIN`: `u1` 👑
- `ROLE_MODERATOR`: `u2` 🛡️
- `ROLE_USER`: `u3` 👤

### Error Codes
- `ERR_UNAUTHORIZED`: `u401` - Insufficient permissions
- `ERR_ALREADY_EXISTS`: `u409` - Resource already exists
- `ERR_NOT_FOUND`: `u404` - Resource not found
- `ERR_INVALID_ROLE`: `u400` - Invalid role specified
- `ERR_CANNOT_REVOKE_SELF`: `u403` - Cannot revoke own role
- `ERR_PROPOSAL_NOT_FOUND`: `u411` - Proposal does not exist
- `ERR_PROPOSAL_EXECUTED`: `u412` - Proposal already executed
- `ERR_ALREADY_VOTED`: `u413` - Admin has already voted
- `ERR_INSUFFICIENT_APPROVALS`: `u414` - Not enough approvals to execute
- `ERR_LOG_LIMIT_REACHED`: `u415` - Maximum log entries reached

### Event Types
- `EVENT_ROLE_ASSIGNED`: `u1` - Role assigned to user
- `EVENT_ROLE_REVOKED`: `u2` - Role revoked from user
- `EVENT_PROFILE_CREATED`: `u3` - User profile created
- `EVENT_PROFILE_UPDATED`: `u4` - User profile updated
- `EVENT_PROFILE_DEACTIVATED`: `u5` - User profile deactivated
- `EVENT_DATA_STORED`: `u6` - Protected data stored
- `EVENT_DATA_DELETED`: `u7` - Protected data deleted
- `EVENT_SYSTEM_PAUSED`: `u8` - System paused
- `EVENT_SYSTEM_UNPAUSED`: `u9` - System unpaused
- `EVENT_PROPOSAL_CREATED`: `u10` - Multi-sig proposal created
- `EVENT_PROPOSAL_VOTED`: `u11` - Vote cast on proposal
- `EVENT_PROPOSAL_EXECUTED`: `u12` - Proposal executed

## 🧪 Testing

Run the test suite to verify contract functionality:

```bash
# Execute all tests
clarinet test

# Run specific test file
clarinet test tests/permissioned-function-access_test.ts
```

## 🔒 Security Features

- ✅ **Hierarchical Access Control**: Higher roles inherit lower role permissions
- ✅ **Self-Revocation Protection**: Users cannot revoke their own roles
- ✅ **Contract Owner Privileges**: Ultimate control maintained by deployer
- ✅ **Input Validation**: All inputs validated before processing
- ✅ **Emergency Controls**: System pause and reset capabilities
- ✅ **Multi-signature Security**: Critical operations require multiple admin approvals
- ✅ **Immutable Audit Trail**: Complete activity logging for compliance and forensics

## 🎓 Learning Objectives

This contract demonstrates:
- 📚 **Access Modifiers**: Function-level permission checks
- 🏗️ **Role Hierarchies**: Structured permission inheritance
- 🔐 **Permission Validation**: Multiple validation patterns
- 📊 **State Management**: Complex data structure handling
- 🚨 **Emergency Patterns**: System control mechanisms
- 🤝 **Multi-signature Workflows**: Collaborative decision-making processes
- 📋 **Audit Trail Implementation**: Activity logging and forensic analysis

## 🛠️ Development

### Project Structure
```
├── contracts/
│   └── permissioned-function-access.clar
├── tests/
│   └── permissioned-function-access_test.ts
├── settings/
├── Clarinet.toml
└── README.md
```

### Contract Functions Overview

| Function | Role Required | Description |
|----------|---------------|-------------|
| `initialize-contract` | Owner | Initialize contract state |
| `assign-role` | Admin+ | Assign roles to users |
| `revoke-role` | Admin+ | Remove user roles |
| `create-user-profile` | User+ | Create user profile |
| `store-protected-data` | Moderator+ | Store sensitive data |
| `delete-protected-data` | Admin+ | Delete sensitive data |
| `pause-system` | Admin+ | Pause system operations |
| `emergency-reset` | Owner | Emergency system reset |
| `create-proposal` | Admin+ | Create multi-sig proposal |
| `vote-on-proposal` | Admin+ | Vote on existing proposal |
| `execute-proposal` | Admin+ | Execute approved proposal |
| `set-multisig-threshold` | Owner | Configure approval threshold |
| `get-activity-log` | Any | Retrieve specific activity log |
| `get-recent-logs` | Moderator+ | Query recent activity logs |
| `get-total-logs` | Any | Get total log count |

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Submit a pull request

## 📜 License

This project is licensed under the MIT License - see the LICENSE file for details.

---

*Built with ❤️ using Clarity and Stacks blockchain technology*
