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

TABLE_NAME = 'segmenthostmappings'
INDEX_NAME = 'ix_segmenthostmappings_host'
COLUMNS = ['host']


class TestRestoreNonLeadingPkIndexes(test_migrations.TestWalkMigrations):
    """Validates the restored non-leading PK column index."""

    def _get_index(self, engine):
        indexes = db_utils.get_indexes(engine, TABLE_NAME)
        return next(
            (index for index in indexes if index['name'] == INDEX_NAME),
            None)

    def _pre_upgrade_93c0cb5422a6(self, engine):
        # The index was dropped by 0aefee21cd87.
        self.assertIsNone(self._get_index(engine))
        return True  # return True so check function is invoked after migrate

    def _check_93c0cb5422a6(self, engine, data):
        index = self._get_index(engine)
        self.assertIsNotNone(index)
        self.assertEqual(COLUMNS, index['column_names'])
