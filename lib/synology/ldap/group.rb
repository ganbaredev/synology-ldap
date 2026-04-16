# frozen_string_literal: true

module Synology
  module Ldap
    class Group
      # Maps Ruby attribute symbols to LDAP attribute names for find_by filters.
      ATTR_MAP = {
        id: "gidNumber",
        name: "cn",
        description: "description"
      }.freeze

      attr_reader :ldap_attrs

      def initialize(ldap_attrs:, client:)
        @ldap_attrs = ldap_attrs
        @client = client
      end

      # Class methods — delegate to the configured module-level client
      class << self
        def all
          Synology::Ldap.client.all_groups
        end

        def find(name_or_id)
          case name_or_id
          when Integer then Synology::Ldap.client.find_group_by(ATTR_MAP[:id] => name_or_id.to_s)
          when String then Synology::Ldap.client.find_group(name_or_id)
          end
        end

        def find_by(attrs)
          Synology::Ldap.client.find_group_by(map_attrs(attrs))
        end

        private

        def map_attrs(attrs)
          attrs.transform_keys { |key| ATTR_MAP.fetch(key.to_sym, key.to_s) }
        end
      end

      # Attributes
      def id
        attr("gidnumber")&.to_i
      end

      def name
        attr("cn")
      end

      def description
        attr("description")
      end

      def dn
        attr("dn")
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

      def attr(ldap_name)
        @ldap_attrs[ldap_name]&.first
      end

      def group_dn?(dn_value)
        dn_value.to_s.match?(/cn=groups/i)
      end

      def cn_from_dn(dn_value)
        dn_value.to_s.split(",").first&.sub(/\Acn=/i, "")
      end
    end
  end
end
