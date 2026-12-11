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

from alembic import op
import sqlalchemy as sa

# Add an index on ipamsubnets (neutron_subnet_id). The IPAM DB driver
# looks up the internal IPAM subnet by its neutron subnet identifier on
# every IP allocation and deallocation, but the column has neither an
# index nor a foreign key, so the lookup full-scans the table.
#
# Revision ID: 6d88439ed896
# Revises: 893b69063b28
# Create Date: 2026-12-11 16:20:00.000000

revision = '6d88439ed896'
down_revision = '893b69063b28'

TABLE_NAME = 'ipamsubnets'
INDEX_NAME = 'ix_ipamsubnets_neutron_subnet_id'
INDEX_COLUMNS = ['neutron_subnet_id']


def upgrade():
    # Guard with an existence check so that the migration is idempotent:
    # the index may already be present if the upgrade is re-run, for
    # example after a partially applied migration.
    inspector = sa.inspect(op.get_bind())
    indexes = {index['name'] for index in
               inspector.get_indexes(TABLE_NAME)}
    if INDEX_NAME not in indexes:
        op.create_index(INDEX_NAME, TABLE_NAME, INDEX_COLUMNS)
