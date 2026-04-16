# frozen_string_literal: true

module Synology
  module Ldap
    class Client
      def initialize(host:, base_dn:, port: 389, tls: false, bind_dn: nil, bind_password: nil)
        @host = host
        @base_dn = base_dn
        @port = port
        @tls = tls
        @bind_dn = bind_dn
        @bind_password = bind_password
      end

      # Authentication — binds directly as the user, then fetches their attributes
      def authenticate(name, password)
        ldap = build_ldap(auth: {method: :simple, username: user_dn(name), password: password})
        return nil unless ldap.bind

        find_user(name)
      end

      # User queries
      def find_user(name)
        entry = search_users(Net::LDAP::Filter.eq("uid", name)).first
        build_user(entry) if entry
      end

      def find_user_by(ldap_attrs)
        entry = search_users(build_filter(ldap_attrs)).first
        build_user(entry) if entry
      end

      def all_users
        search_users(Net::LDAP::Filter.present("uid")).filter_map { |e| build_user(e) }
      end

      def active_users
        search_users(Net::LDAP::Filter.present("uid") & ~Net::LDAP::Filter.eq("shadowExpire", "1")).filter_map { |e| build_user(e) }
      end

      def deactivated_users
        search_users(Net::LDAP::Filter.eq("shadowExpire", "1")).filter_map { |e| build_user(e) }
      end

      # Group queries
      def find_group(name)
        entry = search_groups(Net::LDAP::Filter.eq("cn", name)).first
        build_group(entry) if entry
      end

      def find_group_by(ldap_attrs)
        entry = search_groups(build_filter(ldap_attrs)).first
        build_group(entry) if entry
      end

      def all_groups
        search_groups(Net::LDAP::Filter.present("cn")).filter_map { |e| build_group(e) }
      end

      # Relationship queries — called by value object instance methods
      def groups_for_user(user_name)
        search_groups(Net::LDAP::Filter.eq("memberUid", user_name)).filter_map { |e| build_group(e) }
      end

      def groups_containing_group(group_dn)
        search_groups(Net::LDAP::Filter.eq("member", group_dn)).filter_map { |e| build_group(e) }
      end

      private

      def users_base
        "cn=users,#{@base_dn}"
      end

      def groups_base
        "cn=groups,#{@base_dn}"
      end

      def user_dn(name)
        "uid=#{name},#{users_base}"
      end

      def build_ldap(auth: nil)
        opts = {
          host: @host,
          port: @port,
          base: @base_dn,
          auth: auth || service_auth
        }
        opts[:encryption] = {method: :simple_tls} if @tls
        Net::LDAP.new(opts)
      end

      def service_auth
        if @bind_dn && @bind_password
          {method: :simple, username: @bind_dn, password: @bind_password}
        else
          {method: :anonymous}
        end
      end

      def search_users(filter)
        entries = []
        build_ldap.search(base: users_base, filter: filter, attributes: %w[* entryUUID pwdChangedTime createTimestamp modifyTimestamp]) { |e| entries << e }
        entries
      end

      def search_groups(filter)
        entries = []
        build_ldap.search(base: groups_base, filter: filter, attributes: %w[* entryUUID createTimestamp modifyTimestamp]) { |e| entries << e }
        entries
      end

      def build_filter(attrs)
        attrs.reduce(nil) do |combined, (attr, value)|
          condition = Net::LDAP::Filter.eq(attr.to_s, value.to_s)
          combined ? combined & condition : condition
        end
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
