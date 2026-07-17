# Synology::LDAP

Ruby client for [Synology LDAP Server](https://www.synology.com/en-global/dsm/packages/DirectoryServer) — authenticate users and query directory entries (users and groups).

Synology LDAP Server is an OpenLDAP-based package using the RFC 2307 (`posixAccount` / `posixGroup`) and `inetOrgPerson` schemas. This gem wraps [net-ldap](https://github.com/ruby-ldap/ruby-net-ldap) with a clean Ruby API suited for Rails applications.

## Installation

```ruby
gem "synology-ldap"
```

## Configuration

```ruby
Synology::LDAP.configure do |c|
  c.host          = "nas.example.com"       # required (Settings > FQDN or IP address)
  c.base_dn       = "dc=synology,dc=local"  # required (Settings > Authentication Information > Base DN)
  c.port          = 389                     # default: 389 (auto 636 when encrypted: true)
  c.encrypted     = false                   # default: false, set true if "Force clients to use encrypted connections" is checked
  c.verify_cert   = true                    # default: true, set false to skip TLS certificate verification
  c.bind_name     = "user"                  # required if "Disallow anonymous binds" is checked
  c.bind_password = "pass"                  # required if "Disallow anonymous binds" is checked
end
```

`bind_name` / `bind_password` are required when Synology's "Disallow anonymous binds" is enabled (recommended). Any valid LDAP user can serve as the bind account — Synology's underlying OpenLDAP grants read access to the full directory to any authenticated bind, regardless of group membership. `authenticate` does not use the service account — it binds directly as the user being authenticated.

**Firewall note:** Because any valid user credential grants full directory read access over the LDAP protocol, restrict ports 389 and 636 to trusted application servers only. The LDAP port should never be reachable from user devices or the public internet.

Each call to `configure` starts from a fresh default configuration. To access the configuration object directly: `Synology::LDAP.configuration`.

### Rails initializer

#### With environment variables

```ruby
# config/initializers/synology_ldap.rb
Synology::LDAP.configure do |c|
  c.host          = ENV["LDAP_HOST"]
  c.base_dn       = ENV["LDAP_BASE_DN"]
  c.encrypted     = true
  c.bind_name     = ENV["LDAP_BIND_NAME"]
  c.bind_password = ENV["LDAP_BIND_PASSWORD"]
end
```

#### With Rails credentials

`bind_name` and `bind_password` are sensitive and well-suited for Rails encrypted credentials.

```ruby
# config/initializers/synology_ldap.rb
Synology::LDAP.configure do |c|
  c.host          = "synology.local"
  c.base_dn       = "dc=synology,dc=local"
  c.encrypted     = true
  c.bind_name     = Rails.application.credentials.dig(:synology, :ldap, :bind_name)
  c.bind_password = Rails.application.credentials.dig(:synology, :ldap, :bind_password)
end
```

Credentials structure (`rails credentials:edit`):

```yaml
synology:
  ldap:
    bind_name: ldap_service_account
    bind_password: secret
```

## Usage

All query methods are available on `Synology::LDAP::User` and `Synology::LDAP::Group` and operate against the default client configured above.

### Users
#### User API
```ruby
Synology::LDAP::User.all                           # => Array<User>
Synology::LDAP::User.active                        # => Array<User>  (not deactivated and expiry not reached)
Synology::LDAP::User.deactivated                   # => Array<User>  (deactivated or expiry date has passed)

Synology::LDAP::User.find("alice")                 # => User or nil  (by uid / login name)
Synology::LDAP::User.find_by(email: "a@b.com")     # => User or nil  (AND for multiple attrs)

Synology::LDAP::User.authenticate("alice", "secret")              # => User or nil
Synology::LDAP::User.change_password("alice", "old", "new")       # => true or false
```

**Note:** `find` matches the name exactly — LDAP filter metacharacters (`*`, `(`, `)`, `\`) are escaped, so `find("*")` searches for a literal `*` instead of matching an arbitrary user. The same applies to `Group.find`. Use `find_by` when you want wildcard matching, e.g. `find_by(name: "a*")`.

**Note:** `authenticate` returns `nil` for deactivated accounts even if the password is correct. Synology's deactivated status is not enforced at the LDAP protocol level — the bind itself succeeds — but this gem treats deactivated as an authentication failure.

**Note:** `authenticate` returns `nil` for a blank (`nil` or empty) name or password without contacting the server. An empty password would otherwise be sent as an RFC 4513 *unauthenticated bind*, which some LDAP servers accept as a successful anonymous bind — the classic LDAP authentication bypass. The gem rejects it client-side rather than relying on server configuration.

**Note:** `change_password` returns `false` if the old password is wrong, or if any argument is blank. It binds as the user to verify the old password before performing the change — the service account bind is not used. On success it returns a truthy result and `password_changed_at` will reflect the new timestamp.

#### User attributes

```ruby
# User information
user.name               # => String
user.description        # => String
user.email              # => String
user.deactivated?       # => Boolean  (true if account is deactivated or expiry date has passed)
user.deactivates_after  # => Date or nil  (future expiry date, nil if not set or already deactivated)

# User groups
user.groups             # => Array<Group>   (LDAP search — avoid in loops)
user.group_names        # => Array<String>  (read from memberof on user entry — no extra query)

# More
user.employee_number    # => String
user.department         # => String
user.employee_type      # => String
user.title              # => String
user.work_phone         # => String
user.home_phone         # => String
user.mobile_phone       # => String
user.address            # => String
user.birthday           # => Date or nil

# User management information
user.dn                 # => String   (full distinguished name, e.g. uid=alice,cn=users,dc=synology,dc=local)
user.uuid               # => String   (entryUUID — stable across renames)
user.password_changed_at # => Time or nil (UTC)
user.created_at         # => Time or nil (UTC)
user.updated_at         # => Time or nil (UTC)
user.ldap_attrs         # => Hash     (raw LDAP attributes — all values are arrays)
```

#### User actions

```ruby
user.change_password!("old", "new") # => self (reloaded) or false
user.reload!                        # => self, with fresh ldap_attrs from LDAP
```

### Groups
#### Group API
```ruby
Synology::LDAP::Group.all                          # => Array<Group>
Synology::LDAP::Group.find("admins")               # => Group or nil  (by cn / group name)
Synology::LDAP::Group.find_by(description: "ops*") # => Group or nil  (wildcards supported)
```

#### Group attributes

```ruby
# Group information
group.name          # => String   (cn)
group.description   # => String

# Group membership
group.members           # => Array<User>   (resolves memberUid — single query for all members)

group.subgroups         # => Array<Group>  (nested groups via member DN references)
group.subgroup_names    # => Array<String> (read from ldap_attrs — no extra query)

group.parent_groups     # => Array<Group>  (groups this group belongs to)
group.parent_group_names # => Array<String> (read from memberof on group entry — no extra query)

# Group management information
group.dn            # => String   (full distinguished name, e.g. cn=admins,cn=groups,dc=synology,dc=local)
group.uuid          # => String
group.created_at    # => Time or nil (UTC)
group.updated_at    # => Time or nil (UTC)
group.ldap_attrs    # => Hash     (raw LDAP attributes)
```

#### Group actions

```ruby
group.reload!       # => self, with fresh ldap_attrs from LDAP
```

## Error handling

This gem surfaces three categories of errors:

**Authentication failure** — `User.authenticate` returns `nil` when credentials are wrong. It does not raise.

**Search failures** — `Synology::LDAP::Error` is raised when the server returns a non-success result for a query, instead of silently returning partial or empty results. This catches misconfiguration (e.g. `Invalid Credentials (code 49)` when anonymous binds are disallowed but no `bind_name`/`bind_password` is configured) and truncation (`Size Limit Exceeded (code 4)` when the directory exceeds the server's search size limit).

**Connection / protocol errors** — `Net::LDAP::Error` (and subclasses such as `Net::LDAP::ConnectionRefusedError`) are raised for network failures, TLS errors, or unexpected server responses. These propagate from any query method and should be rescued at the application boundary.

```ruby
begin
  user = Synology::LDAP::User.authenticate(name, password)
rescue Net::LDAP::Error => e
  # server unreachable, TLS handshake failed, etc.
  Rails.logger.error("LDAP connection error: #{e.message}")
  nil
end
```

## Development

```bash
bin/setup          # install dependencies
bundle exec rake   # run tests + linter
bin/console        # interactive prompt
```

## License

MIT