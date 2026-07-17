# frozen_string_literal: true

module Synology
  module LDAP
    class Client
      def initialize(host:, base_dn:, port: nil, encrypted: false, verify_cert: true, bind_name: nil, bind_password: nil)
        @host = host
        @base_dn = base_dn
        @port = port || (encrypted ? 636 : 389)
        @encrypted = encrypted
        @verify_cert = verify_cert
        @bind_name = bind_name
        @bind_password = bind_password
      end

      # Authentication — binds directly as the user, then fetches their attributes
      def authenticate(name, password)
        # A blank password would be sent as an RFC 4513 unauthenticated bind,
        # which some servers accept as a successful anonymous bind
        return nil if name.to_s.empty? || password.to_s.empty?

        ldap = build_ldap(auth: {method: :simple, username: user_dn(name), password: password})
        return nil unless ldap.bind

        find_user(name)
      end

      # Password change — binds as the user to verify old_password, then uses RFC 3062 extended operation
      def change_password(name, old_password, new_password)
        return false if name.to_s.empty? || old_password.to_s.empty? || new_password.to_s.empty?

        ldap = build_ldap(auth: {method: :simple, username: user_dn(name), password: old_password})
        return false unless ldap.bind
        ldap.password_modify(dn: user_dn(name), new_password: new_password)
      end

      # User queries
      def find_user(name)
        entry = search_users(exact_eq("uid", name)).first
        build_user(entry) if entry
      end

      def find_user_by(ldap_attrs)
        entry = search_users(build_and_filter(ldap_attrs)).first
        build_user(entry) if entry
      end

      def all_users
        search_users(Net::LDAP::Filter.present("uid")).filter_map { |e| build_user(e) }
      end

      def active_users
        today = (Time.now.to_i / 86400).to_s
        filter = Net::LDAP::Filter.present("uid") &
          (Net::LDAP::Filter.eq("shadowExpire", "-1") | Net::LDAP::Filter.ge("shadowExpire", today))
        search_users(filter).filter_map { |e| build_user(e) }
      end

      def deactivated_users
        yesterday = (Time.now.to_i / 86400 - 1).to_s
        filter = ~Net::LDAP::Filter.eq("shadowExpire", "-1") & Net::LDAP::Filter.le("shadowExpire", yesterday)
        search_users(filter).filter_map { |e| build_user(e) }
      end

      # Group queries
      def find_group(name)
        entry = search_groups(exact_eq("cn", name)).first
        build_group(entry) if entry
      end

      def find_group_by(ldap_attrs)
        entry = search_groups(build_and_filter(ldap_attrs)).first
        build_group(entry) if entry
      end

      def all_groups
        search_groups(Net::LDAP::Filter.present("cn")).filter_map { |e| build_group(e) }
      end

      # Relationship queries — called by value object instance methods
      def groups_for_user(user_name)
        search_groups(exact_eq("memberUid", user_name)).filter_map { |e| build_group(e) }
      end

      def groups_containing_group(group_dn)
        search_groups(exact_eq("member", group_dn)).filter_map { |e| build_group(e) }
      end

      def members_of_group(uids)
        return [] if uids.empty?
        search_users(build_or_filter("uid", uids)).filter_map { |e| build_user(e) }
      end

      def inspect
        "#<#{self.class} host=#{@host.inspect} port=#{@port} base_dn=#{@base_dn.inspect}>"
      end

      private

      def users_base
        "cn=users,#{@base_dn}"
      end

      def groups_base
        "cn=groups,#{@base_dn}"
      end

      def user_dn(name)
        "uid=#{Net::LDAP::DN.escape(name.to_s)},#{users_base}"
      end

      def build_ldap(auth: nil)
        opts = {
          host: @host,
          port: @port,
          base: @base_dn,
          auth: auth || service_auth
        }

        if @encrypted
          opts[:encryption] = {
            method: :simple_tls,
            tls_options: {
              verify_mode: @verify_cert ? OpenSSL::SSL::VERIFY_PEER : OpenSSL::SSL::VERIFY_NONE
            }
          }
        end

        Net::LDAP.new(opts)
      end

      def service_auth
        if @bind_password
          {method: :simple, username: bind_dn, password: @bind_password}
        else
          {method: :anonymous}
        end
      end

      def bind_dn
        user_dn(@bind_name)
      end

      # The objectClass constraint keeps non-account entries under the search
      # base — the cn=users container itself, or any future non-user entry —
      # from ever matching a user query (same for groups below)
      def search_users(filter)
        search(base: users_base, filter: Net::LDAP::Filter.eq("objectClass", "posixAccount") & filter, attributes: %w[* entryUUID pwdChangedTime createTimestamp modifyTimestamp])
      end

      def search_groups(filter)
        search(base: groups_base, filter: Net::LDAP::Filter.eq("objectClass", "posixGroup") & filter, attributes: %w[* entryUUID createTimestamp modifyTimestamp])
      end

      def search(base:, filter:, attributes:)
        ldap = build_ldap
        entries = []
        ldap.search(base: base, filter: filter, attributes: attributes, ignore_server_caps: true) { |e| entries << e }

        result = ldap.get_operation_result
        unless result.code == Net::LDAP::ResultCodeSuccess
          raise Error, "LDAP search failed: #{result.message} (code #{result.code})"
        end

        entries
      end

      # Exact-match equality — escapes filter metacharacters so "*" matches
      # literally instead of acting as a wildcard (find_by keeps wildcard support
      # via build_and_filter, which does not escape)
      def exact_eq(attr, value)
        Net::LDAP::Filter.eq(attr, Net::LDAP::Filter.escape(value.to_s))
      end

      def build_and_filter(attrs)
        attrs.reduce(nil) do |combined, (attr, value)|
          condition = Net::LDAP::Filter.eq(attr.to_s, value.to_s)
          combined ? combined & condition : condition
        end
      end

      def build_or_filter(attr, values)
        values.map { |v| exact_eq(attr.to_s, v) }.reduce(:|)
      end

      def entry_to_hash(entry)
        hash = {}
        entry.each do |attr_name, values|
          hash[attr_name.to_s] = values
        end
        hash
      end

      def build_user(entry)
        User.new(ldap_attrs: entry_to_hash(entry), client: self)
      end

      def build_group(entry)
        Group.new(ldap_attrs: entry_to_hash(entry), client: self)
      end
    end
  end
end
