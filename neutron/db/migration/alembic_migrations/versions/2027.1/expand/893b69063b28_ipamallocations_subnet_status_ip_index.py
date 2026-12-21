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

# Add a covering index on ipamallocations (ipam_subnet_id, status,
# ip_address) to speed up the IP allocation query, executed on every
# automatic IP allocation (port create), that filters by subnet and
# status and reads the IP address of every matching register.
#
# Revision ID: 893b69063b28
# Revises: 8e6f3c1a9b42
# Create Date: 2026-12-11 16:00:00.000000

revision = '893b69063b28'
down_revision = '8e6f3c1a9b42'

TABLE_NAME = 'ipamallocations'
INDEX_NAME = 'ix_ipamallocations_subnet_status_ip'
INDEX_COLUMNS = ['ipam_subnet_id', 'status', 'ip_address']


def upgrade():
    # Guard with an existence check so that the migration is idempotent:
    # the index may already be present if the upgrade is re-run, for
    # example after a partially applied migration.
    inspector = sa.inspect(op.get_bind())
    indexes = {index['name'] for index in
               inspector.get_indexes(TABLE_NAME)}
    if INDEX_NAME not in indexes:
        op.create_index(INDEX_NAME, TABLE_NAME, INDEX_COLUMNS)
