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

import sqlalchemy as sa

from alembic import op

# Restore the index on the non-leading column of the composite primary
# key of "segmenthostmappings", wrongly dropped by 0aefee21cd87. A
# composite primary key index (a, b) only serves queries filtering by
# the leading column ("a"); the queries filtering by
# "segmenthostmappings.host" need a dedicated index.
#
# NOTE(ralonsoh): check the index before creating it. The alembic
# version can be reverted to a previous revision keeping the schema
# (see for example neutron.tests.functional.db.test_migrations.
# TestWalkMigrationsMixin.test_db_upgrade_is_idempotent); a second
# execution of this script must not fail.
#
# Revision ID: 93c0cb5422a6
# Revises: 6d88439ed896
# Create Date: 2026-12-12 13:00:00.000000

revision = '93c0cb5422a6'
down_revision = '6d88439ed896'

INDEX_NAME = 'ix_segmenthostmappings_host'
TABLE_NAME = 'segmenthostmappings'
COLUMNS = ['host']


def upgrade():
    inspector = sa.inspect(op.get_bind())
    existing_indexes = {
        index['name']
        for index in inspector.get_indexes(TABLE_NAME)
    }
    if INDEX_NAME not in existing_indexes:
        op.create_index(INDEX_NAME, TABLE_NAME, COLUMNS)
