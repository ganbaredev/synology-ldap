# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] - 2026-04-17

### Added

- User and group queries — `all`, `active`, `deactivated`, `find`, `find_by`
- User authentication — `User.authenticate` returns a `User` or `nil`; rejects deactivated accounts even when the LDAP bind succeeds
- Password change — `User.change_password` (class method) and `user.change_password!` (instance method, reloads user on success)
- Account status — `user.deactivated?` and `user.deactivates_after` correctly handle all Synology `shadowExpire` states: never set, immediate, and scheduled future date
- Group membership — `user.groups`, `user.group_names`, `group.members`, `group.subgroups`, `group.parent_groups` and `_names` variants
- Timestamps — `created_at`, `updated_at`, `password_changed_at` parsed to UTC `Time`
- Stable identifier — `uuid` (entryUUID) on both `User` and `Group` for use as a foreign key
- User and group reloading — `user.reload!` and `group.reload!` refreshes attributes from LDAP in place, returns self
- Configuration — `encrypted:`, `verify_cert:`, `bind_name:`, `bind_password:`; each `configure` call starts from fresh defaults
- Raw LDAP attributes — `ldap_attrs` on both `User` and `Group` exposes the full attribute hash for any field not explicitly mapped
