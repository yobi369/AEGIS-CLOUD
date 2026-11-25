""""Trusted local operator commands for initial tenant and agent provisioning."""

import argparse
import json
import secrets
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from aegis_cloud.config import get_settings
from aegis_cloud.db import build_engine
from aegis_cloud.models import Agent, Operator, Organization, OrganizationMembership
from aegis_cloud.security import hash_token, issue_agent_token


