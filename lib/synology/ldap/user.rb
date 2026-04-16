# frozen_string_literal: true

require "date"

module Synology
  module Ldap
    class User
      # Maps Ruby attribute symbols to LDAP attribute names for find_by filters.
      # Keys are lowercase because net-ldap normalizes all attribute names to lowercase.
      ATTR_MAP = {
        id: "uidNumber",
        name: "uid",
        email: "mail",
        description: "gecos",
        title: "title",
        department: "departmentNumber",
        employee_number: "employeeNumber",
        employee_type: "employeeType",
        work_phone: "telephoneNumber",
        home_phone: "homePhone",
        mobile_phone: "mobile",
        address: "postalAddress",
        birthday: "apple-birthday"
      }.freeze

      attr_reader :ldap_attrs

      def initialize(ldap_attrs:, client:)
        @ldap_attrs = ldap_attrs
        @client = client
      end

      # Class methods — delegate to the configured module-level client
      class << self
        def all
          Synology::Ldap.client.all_users
        end

        def active
          Synology::Ldap.client.active_users
        end

        def deactivated
          Synology::Ldap.client.deactivated_users
        end

        def find(name_or_id)
          case name_or_id
          when Integer then Synology::Ldap.client.find_user_by(ATTR_MAP[:id] => name_or_id.to_s)
          when String then Synology::Ldap.client.find_user(name_or_id)
          end
        end

        def find_by(attrs)
          Synology::Ldap.client.find_user_by(map_attrs(attrs))
        end

        def authenticate(name, password)
          Synology::Ldap.client.authenticate(name, password)
        end

        private

        def map_attrs(attrs)
          attrs.transform_keys { |key| ATTR_MAP.fetch(key.to_sym, key.to_s) }
        end
      end

      # Confirmed attributes (from Synology admin guide)
      def id
        attr("uidnumber")&.to_i
      end

      def name
        attr("uid")
      end

      def email
        attr("mail")
      end

      def description
        attr("gecos")
      end

      def dn
        attr("dn")
      end

      # Extended attributes — Synology "More info" tab (inetOrgPerson)
      # Attribute names to be confirmed against a real Synology instance via ldap_attrs.
      def title
        attr("title")
      end

      def department
        attr("departmentnumber")
      end

      def employee_number
        attr("employeenumber")
      end

      def employee_type
        attr("employeetype")
      end

      def work_phone
        attr("telephonenumber")
      end

      def home_phone
        attr("homephone")
      end

      def mobile_phone
        attr("mobile")
      end

      def address
        attr("postaladdress")
      end

      def deactivated?
        attr("shadowexpire") == "1"
      end

      def birthday
        raw = attr("apple-birthday")
        return nil unless raw
        Date.strptime(raw, "%Y%m%d%H%M%SZ")
      rescue Date::Error
        nil
      end

      # Relationships
      def groups
        @client.groups_for_user(name)
      end

      def group_names
        Array(@ldap_attrs["memberof"]).map { |dn| dn.split(",").first&.sub(/\Acn=/i, "") }
      end

      private

      def attr(ldap_name)
        @ldap_attrs[ldap_name]&.first
      end
    end
  end
end
