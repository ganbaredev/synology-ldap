# frozen_string_literal: true

module Synology
  module LDAP
    class Group < Entry
      ATTR_MAP = {
        uuid: "entryUUID",
        dn: "dn",
        name: "cn",
        description: "description",
        created_at: "createTimestamp",
        updated_at: "modifyTimestamp"
      }.freeze

      # Class methods — delegate to the configured module-level client
      class << self
        def all
          Synology::LDAP.client.all_groups
        end

        def find(name)
          Synology::LDAP.client.find_group(name)
        end

        def find_by(attrs)
          ldap_attrs = to_ldap_attrs(attrs)
          Synology::LDAP.client.find_group_by(ldap_attrs)
        end
      end

      # Attributes
      def uuid
        ldap_attr(:uuid)
      end

      def dn
        ldap_attr(:dn)
      end

      def name
        ldap_attr(:name)
      end

      def description
        ldap_attr(:description)
      end

      def created_at
        parse_time(ldap_attr(:created_at))
      end

      def updated_at
        parse_time(ldap_attr(:updated_at))
      end

      # Actions

      def reload!
        fresh = @client.find_group(name)
        @ldap_attrs = fresh.ldap_attrs if fresh
        self
      end

      # Relationships
      def members
        Array(@ldap_attrs["memberuid"]).filter_map { |uid| @client.find_user(uid) }
      end

      def subgroups
        Array(@ldap_attrs["member"])
          .select { |member_dn| group_dn?(member_dn) }
          .filter_map { |member_dn| @client.find_group(cn_from_dn(member_dn)) }
      end

      def parent_groups
        @client.groups_containing_group(dn)
      end

      def subgroup_names
        Array(@ldap_attrs["member"])
          .select { |member_dn| group_dn?(member_dn) }
          .map { |member_dn| cn_from_dn(member_dn) }
      end

      def parent_group_names
        Array(@ldap_attrs["memberof"]).map { |dn| dn.split(",").first&.sub(/\Acn=/i, "") }
      end

      private

      def group_dn?(dn_value)
        dn_value.to_s.match?(/cn=groups/i)
      end

      def cn_from_dn(dn_value)
        dn_value.to_s.split(",").first&.sub(/\Acn=/i, "")
      end
    end
  end
end
