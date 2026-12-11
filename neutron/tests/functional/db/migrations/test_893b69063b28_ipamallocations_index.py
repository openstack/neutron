# Copyright 2026 Red Hat, LLC
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.
#

from oslo_db.sqlalchemy import utils as db_utils

from neutron.tests.functional.db import test_migrations

INDEX_NAME = 'ix_ipamallocations_subnet_status_ip'
INDEX_COLUMNS = ['ipam_subnet_id', 'status', 'ip_address']


class TestIpamAllocationsSubnetStatusIpIndex(
         test_migrations.TestWalkMigrations):
    """Validates the covering index for the ipamallocations table."""

    def _pre_upgrade_893b69063b28(self, engine):
        indexes = db_utils.get_indexes(engine, 'ipamallocations')
        index_columns = [index['column_names'] for index in indexes]
        self.assertNotIn(INDEX_COLUMNS, index_columns)
        return True

    def _check_893b69063b28(self, engine, data):
        indexes = db_utils.get_indexes(engine, 'ipamallocations')
        index = next(
            (index for index in indexes if index['name'] == INDEX_NAME),
            None)
        self.assertIsNotNone(index)
        self.assertEqual(INDEX_COLUMNS, index['column_names'])
