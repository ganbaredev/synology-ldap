# frozen_string_literal: true

module Synology
  module LDAP
    class User < Entry
      ATTR_MAP = {
        uuid: "entryUUID",
        dn: "dn",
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
        birthday: "apple-birthday",
        deactivated: "shadowExpire",
        password_changed_at: "pwdChangedTime",
        created_at: "createTimestamp",
        updated_at: "modifyTimestamp"
      }.freeze

      # Class methods — delegate to the configured module-level client
      class << self
        def all
          Synology::LDAP.client.all_users
        end

        def active
          Synology::LDAP.client.active_users
        end

        def deactivated
          Synology::LDAP.client.deactivated_users
        end

        def find(name)
          Synology::LDAP.client.find_user(name)
        end

        def find_by(attrs)
          ldap_attrs = to_ldap_attrs(attrs)
          Synology::LDAP.client.find_user_by(ldap_attrs)
        end

        def authenticate(name, password)
          user = Synology::LDAP.client.authenticate(name, password)
          user&.deactivated? ? nil : user
        end

        def change_password(name, old_password, new_password)
          Synology::LDAP.client.change_password(name, old_password, new_password)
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

      def email
        ldap_attr(:email)
      end

      def title
        ldap_attr(:title)
      end

      def department
        ldap_attr(:department)
      end

      def employee_number
        ldap_attr(:employee_number)
      end

      def employee_type
        ldap_attr(:employee_type)
      end

      def work_phone
        ldap_attr(:work_phone)
      end

      def home_phone
        ldap_attr(:home_phone)
      end

      def mobile_phone
        ldap_attr(:mobile_phone)
      end

      def address
        ldap_attr(:address)
      end

      def birthday
        parse_date(ldap_attr(:birthday))
      end

      def deactivated?
        val = ldap_attr(:deactivated)
        return false if val.nil? || val == "-1"
        Integer(val) < Time.now.to_i / 86400
      end

      def deactivates_after
        val = ldap_attr(:deactivated)
        return nil if val.nil? || val == "-1"
        days = Integer(val)
        return nil if days < Time.now.to_i / 86400
        Date.new(1970, 1, 1) + days
      end

      def password_changed_at
        parse_time(ldap_attr(:password_changed_at))
      end

      def created_at
        parse_time(ldap_attr(:created_at))
      end

      def updated_at
        parse_time(ldap_attr(:updated_at))
      end

      # Relationships
      def groups
        @client.groups_for_user(name)
      end

      def group_names
        Array(@ldap_attrs["memberof"]).map { |dn| dn.split(",").first&.sub(/\Acn=/i, "") }
      end

      # Actions

      def change_password!(old_password, new_password)
        result = Synology::LDAP.client.change_password(name, old_password, new_password)
        result ? reload! : false
      end

      def reload!
        fresh = @client.find_user(name)
        @ldap_attrs = fresh.ldap_attrs if fresh
        self
      end
    end
  end
end
