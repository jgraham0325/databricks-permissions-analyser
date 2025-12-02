# Databricks notebook source
# MAGIC %md
# MAGIC # Group Permissions Audit
# MAGIC
# MAGIC This notebook retrieves comprehensive permissions for a specified group across all Databricks resources:
# MAGIC - Entitlements (workspace access, cluster creation, etc.)
# MAGIC - SQL Warehouses
# MAGIC - Classic Cluster Policies
# MAGIC - Workspace Folders
# MAGIC - Workflow Jobs
# MAGIC - Classic Clusters
# MAGIC - Instance Pools
# MAGIC - Unity Catalog Objects
# MAGIC - External Locations
# MAGIC
# MAGIC Results are saved to Delta tables for analysis.

# COMMAND ----------

# MAGIC %md
# MAGIC ## Setup and Configuration

# COMMAND ----------

from databricks.sdk import WorkspaceClient
from databricks.sdk.service.iam import PermissionLevel
from databricks.sdk.service.sql import GetWorkspaceWarehouseConfigResponse
import requests
import json
from datetime import datetime
from pyspark.sql import functions as F
from pyspark.sql.types import *

# Initialize Databricks client
w = WorkspaceClient()

# Get current workspace URL and token for REST API calls
ctx = dbutils.notebook.entry_point.getDbutils().notebook().getContext()
workspace_url = ctx.apiUrl().get()
token = ctx.apiToken().get()

# COMMAND ----------

# MAGIC %md
# MAGIC ## Configuration Parameters

# COMMAND ----------

# Widget for group names input (comma-separated)
# Default built-in Databricks groups:
# - users: All workspace members (system group, cannot be deleted)
# - admins: Workspace administrators (system group, cannot be deleted)
# - account users: All users in the Databricks account (system group, cannot be deleted). Only used for UC permissions

dbutils.widgets.text("group_names", "users, admins, account users", "Group Names (comma-separated)")
dbutils.widgets.text("output_catalog", "jg_catalog", "Output Catalog")
dbutils.widgets.text("output_schema", "default", "Output Schema")

# Get parameters
group_names_input = dbutils.widgets.get("group_names")
output_catalog = dbutils.widgets.get("output_catalog")
output_schema = dbutils.widgets.get("output_schema")

# Parse group names from comma-separated string
group_names = [name.strip() for name in group_names_input.split(",") if name.strip()]

if not group_names:
    raise ValueError("Please provide at least one group name")

print(f"Auditing permissions for {len(group_names)} group(s): {', '.join(group_names)}")
print(f"Output location: {output_catalog}.{output_schema}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Helper Functions

# COMMAND ----------

def make_rest_api_call(endpoint, method="GET"):
    """Make a REST API call to Databricks"""
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json"
    }
    url = f"{workspace_url}/api/2.0/{endpoint}"
    
    try:
        if method == "GET":
            response = requests.get(url, headers=headers)
        elif method == "POST":
            response = requests.post(url, headers=headers)
        
        response.raise_for_status()
        return response.json()
    except Exception as e:
        print(f"Error calling {endpoint}: {str(e)}")
        return None

def get_group_id(group_name):
    """Get group ID from group name"""
    try:
        groups = w.groups.list(filter=f'displayName eq "{group_name}"')
        for group in groups:
            if group.display_name == group_name:
                return group.id
        return None
    except Exception as e:
        print(f"Error getting group ID: {str(e)}")
        return None

def check_permissions(object_type, object_id, group_name):
    """Check permissions for a specific object"""
    try:
        endpoint = f"permissions/{object_type}/{object_id}"
        result = make_rest_api_call(endpoint)
        
        if result and 'access_control_list' in result:
            for acl in result['access_control_list']:
                if acl.get('group_name') == group_name:
                    return acl.get('all_permissions', [])
        return []
    except Exception as e:
        print(f"Error checking permissions for {object_type}/{object_id}: {str(e)}")
        return []

# COMMAND ----------

# DBTITLE 1,Initialize data collection lists
# Initialize data collection lists for all resource types
all_entitlements_data = []
all_sql_warehouse_data = []
all_cluster_policy_data = []
all_workspace_folder_data = []
all_job_data = []
all_cluster_data = []
all_pool_data = []
all_catalog_data = []
all_external_location_data = []

print(f"Starting permission audit for {len(group_names)} group(s)...\n")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1. Group Entitlements

# COMMAND ----------

print("Fetching group entitlements...")

for group_name in group_names:
    print(f"  Processing group: {group_name}")
    
    group_id = get_group_id(group_name)
    if not group_id:
        print(f"    Warning: Group '{group_name}' not found, skipping...")
        continue
    
    try:
        group_details = w.groups.get(group_id)
        
        if group_details.entitlements:
            for entitlement in group_details.entitlements:
                all_entitlements_data.append({
                    "group_name": group_name,
                    "entitlement": entitlement.value,
                    "audit_timestamp": datetime.now()
                })
        
        print(f"    Found {len([e for e in all_entitlements_data if e['group_name'] == group_name])} entitlements")
        
    except Exception as e:
        print(f"    Error fetching entitlements: {str(e)}")

# Convert to DataFrame
entitlements_df = spark.createDataFrame(all_entitlements_data) if all_entitlements_data else spark.createDataFrame(
    [], 
    StructType([
        StructField("group_name", StringType()),
        StructField("entitlement", StringType()),
        StructField("audit_timestamp", TimestampType())
    ])
)

print(f"\nTotal entitlements across all groups: {entitlements_df.count()}")
display(entitlements_df)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2. SQL Warehouses

# COMMAND ----------

print("Fetching SQL Warehouse permissions...")

for group_name in group_names:
    print(f"  Processing group: {group_name}")
    
    group_id = get_group_id(group_name)
    if not group_id:
        print(f"    Warning: Group '{group_name}' not found, skipping...")
        continue
    
    try:
        warehouses = w.warehouses.list()
        group_warehouse_count = 0
        
        for warehouse in warehouses:
            permissions = check_permissions("warehouses", warehouse.id, group_name)
            
            if permissions:
                for perm in permissions:
                    all_sql_warehouse_data.append({
                        "group_name": group_name,
                        "warehouse_id": warehouse.id,
                        "warehouse_name": warehouse.name,
                        "warehouse_size": warehouse.cluster_size,
                        "warehouse_state": warehouse.state.value if warehouse.state else None,
                        "permission_level": perm.get('permission_level'),
                        "inherited": perm.get('inherited', False),
                        "inherited_from_object": str(perm.get('inherited_from_object', [])),
                        "audit_timestamp": datetime.now()
                    })
                    group_warehouse_count += 1
        
        print(f"    Found {group_warehouse_count} SQL Warehouse permissions")
        
    except Exception as e:
        print(f"    Error fetching SQL Warehouse permissions: {str(e)}")

sql_warehouse_df = spark.createDataFrame(all_sql_warehouse_data) if all_sql_warehouse_data else spark.createDataFrame(
    [],
    StructType([
        StructField("group_name", StringType()),
        StructField("warehouse_id", StringType()),
        StructField("warehouse_name", StringType()),
        StructField("warehouse_size", StringType()),
        StructField("warehouse_state", StringType()),
        StructField("permission_level", StringType()),
        StructField("inherited", BooleanType()),
        StructField("inherited_from_object", StringType()),
        StructField("audit_timestamp", TimestampType())
    ])
)

print(f"\nTotal SQL Warehouse permissions across all groups: {sql_warehouse_df.count()}")
display(sql_warehouse_df)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3. Classic Cluster Policies

# COMMAND ----------

print("Fetching Cluster Policy permissions...")

for group_name in group_names:
    print(f"  Processing group: {group_name}")
    
    group_id = get_group_id(group_name)
    if not group_id:
        print(f"    Warning: Group '{group_name}' not found, skipping...")
        continue
    
    try:
        policies = w.cluster_policies.list()
        group_policy_count = 0
        
        for policy in policies:
            permissions = check_permissions("cluster-policies", policy.policy_id, group_name)
            
            if permissions:
                for perm in permissions:
                    all_cluster_policy_data.append({
                        "group_name": group_name,
                        "policy_id": policy.policy_id,
                        "policy_name": policy.name,
                        "permission_level": perm.get('permission_level'),
                        "inherited": perm.get('inherited', False),
                        "inherited_from_object": str(perm.get('inherited_from_object', [])),
                        "audit_timestamp": datetime.now()
                    })
                    group_policy_count += 1
        
        print(f"    Found {group_policy_count} Cluster Policy permissions")
        
    except Exception as e:
        print(f"    Error fetching Cluster Policy permissions: {str(e)}")

cluster_policy_df = spark.createDataFrame(all_cluster_policy_data) if all_cluster_policy_data else spark.createDataFrame(
    [],
    StructType([
        StructField("group_name", StringType()),
        StructField("policy_id", StringType()),
        StructField("policy_name", StringType()),
        StructField("permission_level", StringType()),
        StructField("inherited", BooleanType()),
        StructField("inherited_from_object", StringType()),
        StructField("audit_timestamp", TimestampType())
    ])
)

print(f"\nTotal Cluster Policy permissions across all groups: {cluster_policy_df.count()}")
display(cluster_policy_df)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4. Workspace Folders
# MAGIC Root-level workspace folders only

# COMMAND ----------

print("Fetching Workspace Folder permissions...")

def get_directory_id(path):
    """Get the object_id for a workspace directory using the REST API."""
    result = make_rest_api_call(
        endpoint=f"workspace/get-status?path={path}"
    )
    if result and "object_id" in result:
        return result["object_id"]
    else:
        raise ValueError(f"Could not resolve object_id for path: {path}")

def list_root_folders():
    """List all root-level folders under /Workspace."""
    result = make_rest_api_call(
        endpoint="workspace/list?path=/Workspace"
    )
    if result and "objects" in result:
        # Only include directories (type == 'DIRECTORY')
        return [
            obj["path"]
            for obj in result["objects"]
            if obj.get("object_type") == "DIRECTORY"
        ]
    else:
        return []

for group_name in group_names:
    print(f"  Processing group: {group_name}")
    
    group_id = get_group_id(group_name)
    if not group_id:
        print(f"    Warning: Group '{group_name}' not found, skipping...")
        continue
    
    try:
        root_folders = list_root_folders()
        group_folder_count = 0
        
        for folder in root_folders:
            try:
                directory_id = get_directory_id(folder)
                permissions = check_permissions("directories", directory_id, group_name)
                if permissions:
                    for perm in permissions:
                        all_workspace_folder_data.append({
                            "group_name": group_name,
                            "folder_path": folder,
                            "is_root_folder": True,
                            "permission_level": perm.get('permission_level'),
                            "inherited": perm.get('inherited', False),
                            "inherited_from_object": str(perm.get('inherited_from_object', [])),
                            "audit_timestamp": datetime.now()
                        })
                        group_folder_count += 1
            except Exception as e:
                pass  # Skip folders that can't be accessed
        
        print(f"    Found {group_folder_count} Workspace Folder permissions")
        
    except Exception as e:
        print(f"    Error fetching Workspace Folder permissions: {str(e)}")

workspace_folder_df = spark.createDataFrame(all_workspace_folder_data) if all_workspace_folder_data else spark.createDataFrame(
    [],
    StructType([
        StructField("group_name", StringType()),
        StructField("folder_path", StringType()),
        StructField("is_root_folder", BooleanType()),
        StructField("permission_level", StringType()),
        StructField("inherited", BooleanType()),
        StructField("inherited_from_object", StringType()),
        StructField("audit_timestamp", TimestampType())
    ])
)

print(f"\nTotal Workspace Folder permissions across all groups: {workspace_folder_df.count()}")
display(workspace_folder_df)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 5. Databricks Workflow Jobs

# COMMAND ----------

print("Fetching Workflow Job permissions...")

for group_name in group_names:
    print(f"  Processing group: {group_name}")
    
    group_id = get_group_id(group_name)
    if not group_id:
        print(f"    Warning: Group '{group_name}' not found, skipping...")
        continue
    
    try:
        jobs = w.jobs.list()
        group_job_count = 0
        
        for job in jobs:
            permissions = check_permissions("jobs", job.job_id, group_name)
            
            if permissions:
                for perm in permissions:
                    all_job_data.append({
                        "group_name": group_name,
                        "job_id": job.job_id,
                        "job_name": job.settings.name if job.settings else None,
                        "job_creator": job.creator_user_name,
                        "permission_level": perm.get('permission_level'),
                        "inherited": perm.get('inherited', False),
                        "inherited_from_object": str(perm.get('inherited_from_object', [])),
                        "audit_timestamp": datetime.now()
                    })
                    group_job_count += 1
        
        print(f"    Found {group_job_count} Job permissions")
        
    except Exception as e:
        print(f"    Error fetching Job permissions: {str(e)}")

job_df = spark.createDataFrame(all_job_data) if all_job_data else spark.createDataFrame(
    [],
    StructType([
        StructField("group_name", StringType()),
        StructField("job_id", LongType()),
        StructField("job_name", StringType()),
        StructField("job_creator", StringType()),
        StructField("permission_level", StringType()),
        StructField("inherited", BooleanType()),
        StructField("inherited_from_object", StringType()),
        StructField("audit_timestamp", TimestampType())
    ])
)

print(f"\nTotal Job permissions across all groups: {job_df.count()}")
display(job_df)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 6. Classic Clusters

# COMMAND ----------

print("Fetching Classic Cluster permissions...")

for group_name in group_names:
    print(f"  Processing group: {group_name}")
    
    group_id = get_group_id(group_name)
    if not group_id:
        print(f"    Warning: Group '{group_name}' not found, skipping...")
        continue
    
    try:
        clusters = w.clusters.list()
        group_cluster_count = 0
        
        for cluster in clusters:
            permissions = check_permissions("clusters", cluster.cluster_id, group_name)
            
            if permissions:
                for perm in permissions:
                    all_cluster_data.append({
                        "group_name": group_name,
                        "cluster_id": cluster.cluster_id,
                        "cluster_name": cluster.cluster_name,
                        "cluster_source": cluster.cluster_source.value if cluster.cluster_source else None,
                        "state": cluster.state.value if cluster.state else None,
                        "permission_level": perm.get('permission_level'),
                        "inherited": perm.get('inherited', False),
                        "inherited_from_object": str(perm.get('inherited_from_object', [])),
                        "audit_timestamp": datetime.now()
                    })
                    group_cluster_count += 1
        
        print(f"    Found {group_cluster_count} Classic Cluster permissions")
        
    except Exception as e:
        print(f"    Error fetching Classic Cluster permissions: {str(e)}")

cluster_df = spark.createDataFrame(all_cluster_data) if all_cluster_data else spark.createDataFrame(
    [],
    StructType([
        StructField("group_name", StringType()),
        StructField("cluster_id", StringType()),
        StructField("cluster_name", StringType()),
        StructField("cluster_source", StringType()),
        StructField("state", StringType()),
        StructField("permission_level", StringType()),
        StructField("inherited", BooleanType()),
        StructField("inherited_from_object", StringType()),
        StructField("audit_timestamp", TimestampType())
    ])
)

print(f"\nTotal Classic Cluster permissions across all groups: {cluster_df.count()}")
display(cluster_df)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 7. Instance Pools

# COMMAND ----------

print("Fetching Instance Pool permissions...")

for group_name in group_names:
    print(f"  Processing group: {group_name}")
    
    group_id = get_group_id(group_name)
    if not group_id:
        print(f"    Warning: Group '{group_name}' not found, skipping...")
        continue
    
    try:
        pools = w.instance_pools.list()
        group_pool_count = 0
        
        for pool in pools:
            permissions = check_permissions("instance-pools", pool.instance_pool_id, group_name)
            
            if permissions:
                for perm in permissions:
                    all_pool_data.append({
                        "group_name": group_name,
                        "pool_id": pool.instance_pool_id,
                        "pool_name": pool.instance_pool_name,
                        "node_type_id": pool.node_type_id,
                        "state": pool.state.value if pool.state else None,
                        "permission_level": perm.get('permission_level'),
                        "inherited": perm.get('inherited', False),
                        "inherited_from_object": str(perm.get('inherited_from_object', [])),
                        "audit_timestamp": datetime.now()
                    })
                    group_pool_count += 1
        
        print(f"    Found {group_pool_count} Instance Pool permissions")
        
    except Exception as e:
        print(f"    Error fetching Instance Pool permissions: {str(e)}")

pool_df = spark.createDataFrame(all_pool_data) if all_pool_data else spark.createDataFrame(
    [],
    StructType([
        StructField("group_name", StringType()),
        StructField("pool_id", StringType()),
        StructField("pool_name", StringType()),
        StructField("node_type_id", StringType()),
        StructField("state", StringType()),
        StructField("permission_level", StringType()),
        StructField("inherited", BooleanType()),
        StructField("inherited_from_object", StringType()),
        StructField("audit_timestamp", TimestampType())
    ])
)

print(f"\nTotal Instance Pool permissions across all groups: {pool_df.count()}")
display(pool_df)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 8. Unity Catalog Objects

# COMMAND ----------

# Only done for Catalogs, could extend to schemas if needed
print("Fetching UC Catalog permissions...")
from databricks.sdk.service.catalog import SecurableType

all_catalog_data = []

for group_name in group_names:
    print(f"  Processing group: {group_name}")
    
    try:
        catalogs = w.catalogs.list()
        group_catalog_count = 0
        
        for catalog in catalogs:
            if catalog.name == "samples":
                continue
            # Catalog grants
            try:
                grants = w.grants.get_effective(
                    securable_type=SecurableType.CATALOG,
                    full_name=catalog.name,
                    principal=group_name
                )
                if grants.privilege_assignments:
                    for assignment in grants.privilege_assignments:
                        for privilege in assignment.privileges:
                            all_catalog_data.append({
                                "group_name": group_name,
                                "securable_type": "CATALOG",
                                "catalog_name": catalog.name,
                                "schema_name": None,
                                "object_name": None,
                                "privilege": privilege.privilege.value,
                                "inherited": getattr(privilege, "inherited", False),
                                "inherited_from_object": str(getattr(privilege, "inherited_from_name", "")),
                                "inherited_from_type": str(getattr(privilege, "inherited_from_type", "")),
                                "principal": assignment.principal,
                                "audit_timestamp": datetime.now()
                            })
                            group_catalog_count += 1
            except Exception as e:
                if "Could not find principal with name" in str(e):
                    continue  # Silently skip this error
                print(e)
                pass  # Skip catalogs that can't be accessed
        
        print(f"    Found {group_catalog_count} Unity Catalog permissions")
        
    except Exception as e:
        print(f"    Error fetching Unity Catalog permissions: {str(e)}")

schema = StructType([
    StructField("group_name", StringType()),
    StructField("securable_type", StringType()),
    StructField("catalog_name", StringType()),
    StructField("schema_name", StringType()),
    StructField("object_name", StringType()),
    StructField("privilege", StringType()),
    StructField("inherited", BooleanType()),
    StructField("inherited_from_object", StringType()),
    StructField("inherited_from_type", StringType()),
    StructField("principal", StringType()),
    StructField("audit_timestamp", TimestampType())
])

catalog_df = spark.createDataFrame(all_catalog_data, schema) if all_catalog_data else spark.createDataFrame([], schema)

print(f"\nTotal Unity Catalog permissions across all groups: {catalog_df.count()}")
display(catalog_df)

# COMMAND ----------

# Alternative option if there are too many catalogs. Much faster but data is about 2hrs old.
# Not actively used, left here for future reference
# NOTE: This doesn't take permission inheritence into account. e.g. won't show things that 'all account users' have access to, even if your groups is part of that
print("Fetching Unity Catalog permissions from system tables...")

# Build WHERE clause for multiple groups
group_filter = " OR ".join([f"grantee = '{g}'" for g in group_names])

query = f"""
SELECT
  grantee AS group_name,
  'CATALOG' AS securable_type,
  catalog_name,
  NULL AS schema_name,
  NULL AS object_name,
  privilege_type AS privilege,
  grantee AS principal,
  CURRENT_TIMESTAMP() AS audit_timestamp
FROM system.information_schema.catalog_privileges
WHERE {group_filter}

UNION ALL

SELECT
  grantee AS group_name,
  'SCHEMA' AS securable_type,
  catalog_name,
  schema_name,
  NULL AS object_name,
  privilege_type AS privilege,
  grantee AS principal,
  CURRENT_TIMESTAMP() AS audit_timestamp
FROM system.information_schema.schema_privileges
WHERE {group_filter}

UNION ALL

SELECT
  grantee AS group_name,
  'TABLE' AS securable_type,
  table_catalog,
  table_schema,
  table_name,
  privilege_type AS privilege,
  grantee AS principal,
  CURRENT_TIMESTAMP() AS audit_timestamp
FROM system.information_schema.table_privileges
WHERE {group_filter}
"""

# catalog_df = spark.sql(query)
# display(catalog_df)
# print(f"Found {catalog_df.count()} Unity Catalog permissions across all groups")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 9. External Locations

# COMMAND ----------

print("Fetching External Location permissions...")
from databricks.sdk.service.catalog import SecurableType

for group_name in group_names:
    print(f"  Processing group: {group_name}")
    
    try:
        # Get all external locations
        external_locations = w.external_locations.list()
        group_location_count = 0
        
        for location in external_locations:
            try:
                # Get external location grants
                grants = w.grants.get_effective(
                    securable_type=SecurableType.EXTERNAL_LOCATION, 
                    full_name=location.name,
                    principal=group_name
                )
                
                if grants.privilege_assignments:
                    for assignment in grants.privilege_assignments:
                        for privilege in assignment.privileges:
                            all_external_location_data.append({
                                "group_name": group_name,
                                "location_name": location.name,
                                "location_url": location.url,
                                "credential_name": location.credential_name,
                                "privilege": privilege.value if hasattr(privilege, 'value') else str(privilege),
                                "principal": assignment.principal,
                                "audit_timestamp": datetime.now()
                            })
                            group_location_count += 1
            except Exception as e:
                pass  # External location might not be accessible
        
        print(f"    Found {group_location_count} External Location permissions")
        
    except Exception as e:
        print(f"    Error fetching External Location permissions: {str(e)}")

external_location_df = spark.createDataFrame(all_external_location_data) if all_external_location_data else spark.createDataFrame(
    [],
    StructType([
        StructField("group_name", StringType()),
        StructField("location_name", StringType()),
        StructField("location_url", StringType()),
        StructField("credential_name", StringType()),
        StructField("privilege", StringType()),
        StructField("principal", StringType()),
        StructField("audit_timestamp", TimestampType())
    ])
)

print(f"\nTotal External Location permissions across all groups: {external_location_df.count()}")
display(external_location_df)

# COMMAND ----------

# MAGIC %md
# MAGIC ## Create unified permissions table

# COMMAND ----------


print("Creating unified permissions table...")

# Get workspace information
ctx = dbutils.notebook.entry_point.getDbutils().notebook().getContext()
workspace_id = ctx.workspaceId().get()
workspace_url = ctx.apiUrl().get()

# Transform each DataFrame to a common schema
unified_permissions = []

# 1. Entitlements
if entitlements_df.count() > 0:
    entitlements_unified = entitlements_df.select(
        F.lit(workspace_id).alias("workspace_id"),
        F.lit(workspace_url).alias("workspace_url"),
        F.col("group_name"),
        F.lit("ENTITLEMENT").alias("resource_type"),
        F.lit(None).cast("string").alias("resource_id"),
        F.col("entitlement").alias("resource_name"),
        F.lit(None).cast("string").alias("parent_resource"),
        F.col("entitlement").alias("permission_level"),
        F.lit(False).alias("inherited"),
        F.lit(None).cast("string").alias("inherited_from"),
        F.lit(None).cast("string").alias("additional_info"),
        F.col("audit_timestamp")
    )
    unified_permissions.append(entitlements_unified)

# 2. SQL Warehouses
if sql_warehouse_df.count() > 0:
    warehouse_unified = sql_warehouse_df.select(
        F.lit(workspace_id).alias("workspace_id"),
        F.lit(workspace_url).alias("workspace_url"),
        F.col("group_name"),
        F.lit("SQL_WAREHOUSE").alias("resource_type"),
        F.col("warehouse_id").alias("resource_id"),
        F.col("warehouse_name").alias("resource_name"),
        F.lit(None).cast("string").alias("parent_resource"),
        F.col("permission_level"),
        F.col("inherited"),
        F.col("inherited_from_object").alias("inherited_from"),
        F.concat_ws(", ", 
            F.concat(F.lit("size: "), F.coalesce(F.col("warehouse_size"), F.lit("N/A"))),
            F.concat(F.lit("state: "), F.coalesce(F.col("warehouse_state"), F.lit("N/A")))
        ).alias("additional_info"),
        F.col("audit_timestamp")
    )
    unified_permissions.append(warehouse_unified)

# 3. Cluster Policies
if cluster_policy_df.count() > 0:
    policy_unified = cluster_policy_df.select(
        F.lit(workspace_id).alias("workspace_id"),
        F.lit(workspace_url).alias("workspace_url"),
        F.col("group_name"),
        F.lit("CLUSTER_POLICY").alias("resource_type"),
        F.col("policy_id").alias("resource_id"),
        F.col("policy_name").alias("resource_name"),
        F.lit(None).cast("string").alias("parent_resource"),
        F.col("permission_level"),
        F.col("inherited"),
        F.col("inherited_from_object").alias("inherited_from"),
        F.lit(None).cast("string").alias("additional_info"),
        F.col("audit_timestamp")
    )
    unified_permissions.append(policy_unified)

# 4. Workspace Folders
if workspace_folder_df.count() > 0:
    folder_unified = workspace_folder_df.select(
        F.lit(workspace_id).alias("workspace_id"),
        F.lit(workspace_url).alias("workspace_url"),
        F.col("group_name"),
        F.lit("WORKSPACE_FOLDER").alias("resource_type"),
        F.col("folder_path").alias("resource_id"),
        F.col("folder_path").alias("resource_name"),
        F.lit(None).cast("string").alias("parent_resource"),
        F.col("permission_level"),
        F.col("inherited"),
        F.col("inherited_from_object").alias("inherited_from"),
        F.concat(F.lit("is_root: "), F.col("is_root_folder").cast("string")).alias("additional_info"),
        F.col("audit_timestamp")
    )
    unified_permissions.append(folder_unified)

# 5. Jobs
if job_df.count() > 0:
    job_unified = job_df.select(
        F.lit(workspace_id).alias("workspace_id"),
        F.lit(workspace_url).alias("workspace_url"),
        F.col("group_name"),
        F.lit("JOB").alias("resource_type"),
        F.col("job_id").cast("string").alias("resource_id"),
        F.col("job_name").alias("resource_name"),
        F.lit(None).cast("string").alias("parent_resource"),
        F.col("permission_level"),
        F.col("inherited"),
        F.col("inherited_from_object").alias("inherited_from"),
        F.concat(F.lit("creator: "), F.coalesce(F.col("job_creator"), F.lit("N/A"))).alias("additional_info"),
        F.col("audit_timestamp")
    )
    unified_permissions.append(job_unified)

# 6. Classic Clusters
if cluster_df.count() > 0:
    cluster_unified = cluster_df.select(
        F.lit(workspace_id).alias("workspace_id"),
        F.lit(workspace_url).alias("workspace_url"),
        F.col("group_name"),
        F.lit("CLUSTER").alias("resource_type"),
        F.col("cluster_id").alias("resource_id"),
        F.col("cluster_name").alias("resource_name"),
        F.lit(None).cast("string").alias("parent_resource"),
        F.col("permission_level"),
        F.col("inherited"),
        F.col("inherited_from_object").alias("inherited_from"),
        F.concat_ws(", ",
            F.concat(F.lit("source: "), F.coalesce(F.col("cluster_source"), F.lit("N/A"))),
            F.concat(F.lit("state: "), F.coalesce(F.col("state"), F.lit("N/A")))
        ).alias("additional_info"),
        F.col("audit_timestamp")
    )
    unified_permissions.append(cluster_unified)

# 7. Instance Pools
if pool_df.count() > 0:
    pool_unified = pool_df.select(
        F.lit(workspace_id).alias("workspace_id"),
        F.lit(workspace_url).alias("workspace_url"),
        F.col("group_name"),
        F.lit("INSTANCE_POOL").alias("resource_type"),
        F.col("pool_id").alias("resource_id"),
        F.col("pool_name").alias("resource_name"),
        F.lit(None).cast("string").alias("parent_resource"),
        F.col("permission_level"),
        F.col("inherited"),
        F.col("inherited_from_object").alias("inherited_from"),
        F.concat_ws(", ",
            F.concat(F.lit("node_type: "), F.coalesce(F.col("node_type_id"), F.lit("N/A"))),
            F.concat(F.lit("state: "), F.coalesce(F.col("state"), F.lit("N/A")))
        ).alias("additional_info"),
        F.col("audit_timestamp")
    )
    unified_permissions.append(pool_unified)

# 8. Unity Catalog
if catalog_df.count() > 0:
    catalog_unified = catalog_df.select(
        F.lit(workspace_id).alias("workspace_id"),
        F.lit(workspace_url).alias("workspace_url"),
        F.col("group_name"),
        F.col("securable_type").alias("resource_type"),
        F.concat_ws(".", 
            F.col("catalog_name"),
            F.coalesce(F.col("schema_name"), F.lit("")),
            F.coalesce(F.col("object_name"), F.lit(""))
        ).alias("resource_id"),
        F.concat_ws(".", 
            F.col("catalog_name"),
            F.coalesce(F.col("schema_name"), F.lit("")),
            F.coalesce(F.col("object_name"), F.lit(""))
        ).alias("resource_name"),
        F.when(F.col("schema_name").isNotNull(), F.col("catalog_name"))
         .when(F.col("object_name").isNotNull(), F.concat_ws(".", F.col("catalog_name"), F.col("schema_name")))
         .otherwise(None).alias("parent_resource"),
        F.col("privilege").alias("permission_level"),
        F.lit(False).alias("inherited"),
        F.lit(None).cast("string").alias("inherited_from"),
        F.concat(F.lit("principal: "), F.col("principal")).alias("additional_info"),
        F.col("audit_timestamp")
    )
    unified_permissions.append(catalog_unified)

# 9. External Locations
if external_location_df.count() > 0:
    location_unified = external_location_df.select(
        F.lit(workspace_id).alias("workspace_id"),
        F.lit(workspace_url).alias("workspace_url"),
        F.col("group_name"),
        F.lit("EXTERNAL_LOCATION").alias("resource_type"),
        F.col("location_name").alias("resource_id"),
        F.col("location_name").alias("resource_name"),
        F.lit(None).cast("string").alias("parent_resource"),
        F.col("privilege").alias("permission_level"),
        F.lit(False).alias("inherited"),
        F.lit(None).cast("string").alias("inherited_from"),
        F.concat_ws(", ",
            F.concat(F.lit("url: "), F.col("location_url")),
            F.concat(F.lit("credential: "), F.coalesce(F.col("credential_name"), F.lit("N/A"))),
            F.concat(F.lit("principal: "), F.col("principal"))
        ).alias("additional_info"),
        F.col("audit_timestamp")
    )
    unified_permissions.append(location_unified)

# Union all DataFrames
if unified_permissions:
    unified_df = unified_permissions[0]
    for df in unified_permissions[1:]:
        unified_df = unified_df.union(df)
    
    # Add partition columns for better query performance
    unified_df = unified_df.withColumn("audit_date", F.to_date(F.col("audit_timestamp")))
    
    print(f"Created unified permissions table with {unified_df.count()} total permissions")
else:
    # Create empty DataFrame with schema
    unified_df = spark.createDataFrame(
        [],
        StructType([
            StructField("workspace_id", StringType()),
            StructField("workspace_url", StringType()),
            StructField("group_name", StringType()),
            StructField("resource_type", StringType()),
            StructField("resource_id", StringType()),
            StructField("resource_name", StringType()),
            StructField("parent_resource", StringType()),
            StructField("permission_level", StringType()),
            StructField("inherited", BooleanType()),
            StructField("inherited_from", StringType()),
            StructField("additional_info", StringType()),
            StructField("audit_timestamp", TimestampType()),
            StructField("audit_date", DateType())
        ])
    )
    print("No permissions found - created empty unified table")

display(unified_df)

# COMMAND ----------

# MAGIC %md
# MAGIC ## Save Results to Delta Tables

# COMMAND ----------

# Set output mode here
output_mode = "overwrite"

# Create schema if it doesn't exist
spark.sql(f"CREATE SCHEMA IF NOT EXISTS {output_catalog}.{output_schema}")

# Save each DataFrame to a Delta table
print(f"Saving results to {output_catalog}.{output_schema}...")

# 1. Entitlements
table_name = f"{output_catalog}.{output_schema}.group_entitlements"
entitlements_df.write.format("delta").mode(output_mode).option("mergeSchema", "true").saveAsTable(table_name)
print(f"✓ Saved entitlements to {table_name}")

# 2. SQL Warehouses
table_name = f"{output_catalog}.{output_schema}.group_sql_warehouse_permissions"
sql_warehouse_df.write.format("delta").mode(output_mode).option("mergeSchema", "true").saveAsTable(table_name)
print(f"✓ Saved SQL Warehouse permissions to {table_name}")

# 3. Cluster Policies
table_name = f"{output_catalog}.{output_schema}.group_cluster_policy_permissions"
cluster_policy_df.write.format("delta").mode(output_mode).option("mergeSchema", "true").saveAsTable(table_name)
print(f"✓ Saved Cluster Policy permissions to {table_name}")

# 4. Workspace Folders
table_name = f"{output_catalog}.{output_schema}.group_workspace_folder_permissions"
workspace_folder_df.write.format("delta").mode(output_mode).option("mergeSchema", "true").saveAsTable(table_name)
print(f"✓ Saved Workspace Folder permissions to {table_name}")

# 5. Jobs
table_name = f"{output_catalog}.{output_schema}.group_job_permissions"
job_df.write.format("delta").mode(output_mode).option("mergeSchema", "true").saveAsTable(table_name)
print(f"✓ Saved Job permissions to {table_name}")

# 6. Classic Clusters
table_name = f"{output_catalog}.{output_schema}.group_cluster_permissions"
cluster_df.write.format("delta").mode(output_mode).option("mergeSchema", "true").saveAsTable(table_name)
print(f"✓ Saved Classic Cluster permissions to {table_name}")

# 7. Instance Pools
table_name = f"{output_catalog}.{output_schema}.group_pool_permissions"
pool_df.write.format("delta").mode(output_mode).option("mergeSchema", "true").saveAsTable(table_name)
print(f"✓ Saved Instance Pool permissions to {table_name}")

# 8. Unity Catalog
table_name = f"{output_catalog}.{output_schema}.group_catalog_permissions"
catalog_df.write.format("delta").mode(output_mode).option("mergeSchema", "true").saveAsTable(table_name)
print(f"✓ Saved Unity Catalog permissions to {table_name}")

# 9. External Locations
table_name = f"{output_catalog}.{output_schema}.group_external_location_permissions"
external_location_df.write.format("delta").mode(output_mode).option("mergeSchema", "true").saveAsTable(table_name)
print(f"✓ Saved External Location permissions to {table_name}")

# 10. Unified Permissions (NEW!)
table_name = f"{output_catalog}.{output_schema}.group_permissions_unified"
unified_df.write.format("delta").mode(output_mode).option("mergeSchema", "true").partitionBy("audit_date", "workspace_id").saveAsTable(table_name)
print(f"✓ Saved unified permissions to {table_name}")

print("\n✅ All results saved successfully!")