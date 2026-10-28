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

import sqlalchemy as sa

from neutron.db import migration


# Add table for EVPN L2 instances
#
# Revision ID: 8e6f3c1a9b42
# Revises: d4b7e5f2a1c3
# Create Date: 2026-10-27 00:00:00.000000

revision = '8e6f3c1a9b42'
down_revision = 'd4b7e5f2a1c3'


def upgrade():
    migration.create_table_if_not_exists(
        'evpn_l2_instances',
        sa.Column('network_id', sa.String(length=36), nullable=False),
        sa.Column('mapping_id', sa.String(length=36), nullable=False),
        sa.ForeignKeyConstraint(['network_id'], ['networks.id'],
                                ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['mapping_id'], ['vni_vlan_mapping.id'],
                                ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('network_id'),
        sa.UniqueConstraint('mapping_id'),
    )
