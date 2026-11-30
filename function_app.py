import azure.functions as func
import base64
import csv
import io
import json
import mssql_python
import os
import uuid
import logging

from datetime import datetime, timedelta, timezone
from functools import wraps

from azure.identity import DefaultAzureCredential
from azure.storage.blob import (
    BlobServiceClient,
    BlobSasPermissions,
    ContentSettings,
    generate_blob_sas
)


# =========================================================
# HISTORICAL ERP API AUTHORIZATION
# Azure App Service Authentication (Easy Auth) must be
# configured to require authentication before requests reach
# this Function App. Easy Auth validates the incoming token and
# supplies X-MS-CLIENT-PRINCIPAL to this code.
# =========================================================

REQUIRED_API_SCOPE = "historicalerp.read"
REQUIRED_API_ROLE = "HistoricalERP.Access"


def authorize_erp_request(req: func.HttpRequest):
    encoded_principal = req.headers.get("X-MS-CLIENT-PRINCIPAL")

    if not encoded_principal:
        return func.HttpResponse(
            json.dumps({"error": "Authentication required."}),
            mimetype="application/json",
            status_code=401
        )

    try:
        padding = "=" * (-len(encoded_principal) % 4)
        principal_json = base64.b64decode(
            encoded_principal + padding,
            validate=True
        ).decode("utf-8")
        principal = json.loads(principal_json)

        # This API is intended to accept Microsoft Entra identities only.
        if str(principal.get("auth_typ", "")).lower() != "aad":
            return func.HttpResponse(
                json.dumps({"error": "A Microsoft Entra identity is required."}),
                mimetype="application/json",
                status_code=401
            )

        claims = principal.get("claims", [])
        if not isinstance(claims, list):
            raise ValueError("Invalid claims collection")

        role_claim_type = str(principal.get("role_typ", "roles")).lower()
        scopes = set()
        roles = set()

        for claim in claims:
            if not isinstance(claim, dict):
                continue

            claim_type = str(claim.get("typ", "")).lower()
            claim_value = str(claim.get("val", "")).strip()

            if not claim_value:
                continue

            # Easy Auth may map the delegated scope claim to either
            # 'scp'/'scope' or the Microsoft claims URI ending in '/scope'.
            if (
                claim_type in ("scp", "scope")
                or claim_type.endswith("/scope")
            ):
                scopes.update(claim_value.split())

            # Use Easy Auth's role_typ when present, and support the
            # standard role/roles claim names and Microsoft role URI.
            if (
                claim_type == role_claim_type
                or claim_type in ("role", "roles")
                or claim_type.endswith("/role")
            ):
                roles.add(claim_value)

    except Exception:
        return func.HttpResponse(
            json.dumps({"error": "Unable to read the authenticated identity claims."}),
            mimetype="application/json",
            status_code=401
        )

    if REQUIRED_API_SCOPE not in scopes:
        return func.HttpResponse(
            json.dumps({
                "error": "You do not have the required API permission.",
                "required_scope": REQUIRED_API_SCOPE
            }),
            mimetype="application/json",
            status_code=403
        )

    if REQUIRED_API_ROLE not in roles:
        return func.HttpResponse(
            json.dumps({
                "error": "You are not authorized to access Harlan historical ERP data.",
                "required_role": REQUIRED_API_ROLE
            }),
            mimetype="application/json",
            status_code=403
        )

    return None


def require_erp_access(handler):
    @wraps(handler)
    def wrapped(req: func.HttpRequest) -> func.HttpResponse:
        auth_response = authorize_erp_request(req)
        if auth_response is not None:
            return auth_response
        return handler(req)

    return wrapped


app = func.FunctionApp()


# =========================================================
# 1. SQL CONNECTION TEST
# =========================================================

@app.route(
    route="sql-connection-test",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def sql_connection_test(req: func.HttpRequest) -> func.HttpResponse:
    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"

    result = {
        "server": server,
        "database": database,
        "authentication": "Managed Identity",
        "connection": "Not tested",
        "view_query": "Not tested"
    }

    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )

        conn = mssql_python.connect(connection_string)
        result["connection"] = "Success"
        cursor = conn.cursor()

        cursor.execute("""
            SELECT DB_NAME(), USER_NAME(), ORIGINAL_LOGIN()
        """)
        identity = cursor.fetchone()

        if identity:
            result["database_name"] = identity[0]
            result["database_user"] = identity[1]
            result["original_login"] = identity[2]

        cursor.execute("""
            SELECT COUNT(*)
            FROM INFORMATION_SCHEMA.VIEWS
        """)
        count_row = cursor.fetchone()
        result["accessible_view_count"] = count_row[0]

        cursor.execute("""
            SELECT TOP (25) TABLE_SCHEMA, TABLE_NAME
            FROM INFORMATION_SCHEMA.VIEWS
            ORDER BY TABLE_SCHEMA, TABLE_NAME
        """)
        rows = cursor.fetchall()
        result["accessible_views"] = [
            {"schema": row[0], "view": row[1]}
            for row in rows
        ]
        result["view_query"] = "Success"

    except Exception as e:
        if result["connection"] == "Success":
            result["view_query"] = "Failed"
        else:
            result["connection"] = "Failed"
        result["error"] = str(e)

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()

    return func.HttpResponse(
        json.dumps(result, indent=2),
        mimetype="application/json",
        status_code=200
    )


# =========================================================
# 2. CUSTOMER SEARCH
# =========================================================

@app.route(
    route="erp-customer-search",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_customer_search(req: func.HttpRequest) -> func.HttpResponse:
    search = (req.params.get("search") or "").strip()

    if len(search) < 2:
        return func.HttpResponse(
            json.dumps({"error": "Please provide at least two characters for customer search."}),
            mimetype="application/json",
            status_code=400
        )
    if len(search) > 100:
        return func.HttpResponse(
            json.dumps({"error": "Search term cannot exceed 100 characters."}),
            mimetype="application/json",
            status_code=400
        )

    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"
    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )
        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT TOP (25)
                CustNum, CustSeq, Name, City, State, Territory,
                CustomerType, CustomerTypeDescription,
                CustomerAccountStatusID, CustomerAccountStatusDescription
            FROM dbo.ESBCustomerView
            WHERE Name IS NOT NULL
              AND LTRIM(RTRIM(Name)) <> ''
              AND (
                  LTRIM(RTRIM(CustNum)) LIKE %(search)s
                  OR Name LIKE %(search)s
              )
            ORDER BY Name, CustNum, CustSeq
        """, {"search": f"%{search}%"})

        rows = cursor.fetchall()
        customers = [
            {
                "customer_number": str(row[0]).strip() if row[0] else None,
                "customer_sequence": row[1],
                "name": row[2],
                "city": row[3],
                "state": row[4],
                "territory": row[5],
                "customer_type": row[6],
                "customer_type_description": row[7],
                "account_status_id": row[8],
                "account_status": row[9]
            }
            for row in rows
        ]

        result = {
            "connection": "Success",
            "view": "dbo.ESBCustomerView",
            "search_term": search,
            "returned_rows": len(customers),
            "customers": customers
        }
        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        return func.HttpResponse(
            json.dumps({"connection": "Failed", "error": str(e)}),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()



# =========================================================
# 3. SALES ORDER SEARCH WITH PAGINATION
# =========================================================

@app.route(
    route="erp-sales-order-search",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_sales_order_search(req: func.HttpRequest) -> func.HttpResponse:
    search = (req.params.get("search") or "").strip()

    if len(search) < 2:
        return func.HttpResponse(
            json.dumps({"error": "Please provide at least two characters."}),
            mimetype="application/json",
            status_code=400
        )

    if len(search) > 100:
        return func.HttpResponse(
            json.dumps({"error": "Search term cannot exceed 100 characters."}),
            mimetype="application/json",
            status_code=400
        )

    # Pagination parameters
    try:
        page_size = int(req.params.get("page_size", "100"))
        offset = int(req.params.get("offset", "0"))
    except (ValueError, TypeError):
        return func.HttpResponse(
            json.dumps({
                "error": "page_size and offset must be valid integers."
            }),
            mimetype="application/json",
            status_code=400
        )

    if page_size < 1 or page_size > 100:
        return func.HttpResponse(
            json.dumps({
                "error": "page_size must be between 1 and 100."
            }),
            mimetype="application/json",
            status_code=400
        )

    if offset < 0:
        return func.HttpResponse(
            json.dumps({
                "error": "offset cannot be negative."
            }),
            mimetype="application/json",
            status_code=400
        )

    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"
    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )

        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        search_params = {"search": f"%{search}%"}

        # Count all matching records
        cursor.execute("""
            SELECT COUNT_BIG(*)
            FROM dbo.ESBSalesOrderView
            WHERE
                LTRIM(RTRIM(CoNum)) LIKE %(search)s
                OR LTRIM(RTRIM(CustomerID)) LIKE %(search)s
                OR CustomerName LIKE %(search)s
                OR CustPo LIKE %(search)s
        """, search_params)

        total_matching_rows = int(cursor.fetchone()[0])

        # Retrieve the requested page
        cursor.execute("""
            SELECT
                CoNum, OrderDate, DerStat, DerStatDescription,
                CustomerID, CustomerName, CustPo, DerExtAmt, Whse
            FROM dbo.ESBSalesOrderView
            WHERE
                LTRIM(RTRIM(CoNum)) LIKE %(search)s
                OR LTRIM(RTRIM(CustomerID)) LIKE %(search)s
                OR CustomerName LIKE %(search)s
                OR CustPo LIKE %(search)s
            ORDER BY OrderDate DESC, CoNum DESC
            OFFSET %(offset)s ROWS
            FETCH NEXT %(page_size)s ROWS ONLY
        """, {
            "search": f"%{search}%",
            "offset": offset,
            "page_size": page_size
        })

        rows = cursor.fetchall()

        orders = [
            {
                "sales_order": str(row[0]).strip() if row[0] else None,
                "order_date": row[1],
                "status": row[2],
                "status_description": row[3],
                "customer_number": str(row[4]).strip() if row[4] else None,
                "customer_name": row[5],
                "customer_po": row[6],
                "order_amount": row[7],
                "warehouse": row[8]
            }
            for row in rows
        ]

        next_offset = offset + len(orders)
        has_more = next_offset < total_matching_rows

        result = {
            "connection": "Success",
            "view": "dbo.ESBSalesOrderView",
            "search_term": search,
            "total_matching_rows": total_matching_rows,
            "returned_rows": len(orders),
            "page_size": page_size,
            "offset": offset,
            "next_offset": next_offset if has_more else None,
            "has_more": has_more,
            "sales_orders": orders
        }

        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        return func.HttpResponse(
            json.dumps({"connection": "Failed", "error": str(e)}),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =========================================================
# 4. SALES ORDER CSV EXPORT
# Exact customer number match; exports all matching rows.
# =========================================================

@app.route(
    route="erp-sales-order-export",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_sales_order_export(req: func.HttpRequest) -> func.HttpResponse:

    customer_number = (req.params.get("customer_number") or "").strip()

    if not customer_number:
        return func.HttpResponse(
            json.dumps({"error": "Please provide a customer number."}),
            mimetype="application/json",
            status_code=400
        )

    if len(customer_number) > 50:
        return func.HttpResponse(
            json.dumps({"error": "Customer number is too long."}),
            mimetype="application/json",
            status_code=400
        )

    storage_account = os.environ.get("ERP_EXPORT_STORAGE_ACCOUNT")
    container_name = os.environ.get("ERP_EXPORT_CONTAINER")

    if not storage_account or not container_name:
        return func.HttpResponse(
            json.dumps({"error": "Export storage configuration is missing."}),
            mimetype="application/json",
            status_code=500
        )

    conn = None
    cursor = None

    try:
        # Connect to historical SyteLine SQL database.
        server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
        database = "HARLAN_APP_0709"

        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )

        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        # Exact customer-number match.
        cursor.execute("""
            SELECT
                CoNum, OrderDate, DerStat, DerStatDescription,
                CustomerID, CustomerName, CustPo, DerExtAmt, Whse
            FROM dbo.ESBSalesOrderView
            WHERE LTRIM(RTRIM(CustomerID)) = %(customer_number)s
            ORDER BY OrderDate DESC, CoNum DESC
        """, {"customer_number": customer_number})

        rows = cursor.fetchall()

        # Generate CSV in memory.
        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow([
            "Sales Order",
            "Order Date",
            "Status",
            "Status Description",
            "Customer Number",
            "Customer Name",
            "Customer PO",
            "Order Amount",
            "Warehouse"
        ])

        for row in rows:
            writer.writerow([
                str(row[0]).strip() if row[0] else "",
                row[1],
                row[2],
                row[3],
                str(row[4]).strip() if row[4] else "",
                row[5],
                row[6],
                row[7],
                row[8]
            ])

        csv_content = output.getvalue().encode("utf-8-sig")
        output.close()

        # Use the Function App's managed identity.
        credential = DefaultAzureCredential()

        account_url = f"https://{storage_account}.blob.core.windows.net"

        blob_service = BlobServiceClient(
            account_url=account_url,
            credential=credential
        )

        blob_name = (
            f"sales-orders/customer-{customer_number}/"
            f"sales-orders-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-"
            f"{uuid.uuid4().hex[:8]}.csv"
        )

        blob_client = blob_service.get_blob_client(
            container=container_name,
            blob=blob_name
        )

        blob_client.upload_blob(
            csv_content,
            overwrite=False,
            content_settings=ContentSettings(
                content_type="text/csv; charset=utf-8"
            )
        )

        # Generate a short-lived user-delegation SAS URL.
        now = datetime.now(timezone.utc)
        starts_on = now - timedelta(minutes=5)
        expires_on = now + timedelta(minutes=15)

        delegation_key = blob_service.get_user_delegation_key(
            key_start_time=starts_on,
            key_expiry_time=expires_on
        )

        sas_token = generate_blob_sas(
            account_name=storage_account,
            container_name=container_name,
            blob_name=blob_name,
            user_delegation_key=delegation_key,
            permission=BlobSasPermissions(read=True),
            start=starts_on,
            expiry=expires_on
        )

        download_url = f"{blob_client.url}?{sas_token}"

        return func.HttpResponse(
            json.dumps({
                "connection": "Success",
                "customer_number": customer_number,
                "exported_rows": len(rows),
                "file_name": blob_name.split("/")[-1],
                "container": container_name,
                "download_url": download_url,
                "link_expires_utc": expires_on.isoformat(),
                "message": "CSV export created successfully."
            }, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        return func.HttpResponse(
            json.dumps({
                "connection": "Failed",
                "error": str(e)
            }),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()



# =========================================================
# 5. PRODUCTION ORDER CSV EXPORT
# Exports historical production orders for an exact item.
# =========================================================

@app.route(
    route="erp-production-export",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_production_export(req: func.HttpRequest) -> func.HttpResponse:

    item_number = (req.params.get("item_number") or "").strip()

    if not item_number:
        return func.HttpResponse(
            json.dumps({
                "error": "An item_number is required. Provide an exact item number."
            }),
            mimetype="application/json",
            status_code=400
        )

    if len(item_number) > 100:
        return func.HttpResponse(
            json.dumps({
                "error": "Item number cannot exceed 100 characters."
            }),
            mimetype="application/json",
            status_code=400
        )

    storage_account = os.environ.get("ERP_EXPORT_STORAGE_ACCOUNT")
    container_name = os.environ.get("ERP_EXPORT_CONTAINER")

    if not storage_account or not container_name:
        return func.HttpResponse(
            json.dumps({
                "error": "Export storage configuration is missing."
            }),
            mimetype="application/json",
            status_code=500
        )

    conn = None
    cursor = None

    try:
        server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
        database = "HARLAN_APP_0709"

        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )

        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        sql = """
            SELECT
                Job, Suffix, Item, ItemDescription, Description,
                Status, StatusDesc, OrderQty, DueQty, ProducedQty,
                ItemUM, StartDate, EndDate, DueDate,
                EstMatlCost, EstLaborCost, EstFixOvhdCost,
                EstVarOvhdCost, EstOutsideCost, EstBurdenCost,
                EstTotalCost, ActMatlCost, ActLaborCost,
                ActFixOvhdCost, ActVarOvhdCost, ActOutsideCost,
                ActBurdenCost, ActTotalCost, WhseID
            FROM dbo.ESBProductionOrderView
            WHERE LTRIM(RTRIM(Item)) = %(item_number)s
            ORDER BY
                CASE WHEN DueDate IS NULL THEN 1 ELSE 0 END,
                DueDate, Job, Suffix
        """

        cursor.execute(sql, {"item_number": item_number})
        rows = cursor.fetchall()

        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow([
            "Job Number",
            "Job Suffix",
            "Item",
            "Item Description",
            "Production Description",
            "Status",
            "Status Description",
            "Order Quantity",
            "Due Quantity",
            "Produced Quantity",
            "Unit of Measure",
            "Start Date",
            "End Date",
            "Due Date",
            "Estimated Material Cost",
            "Estimated Labor Cost",
            "Estimated Fixed Overhead",
            "Estimated Variable Overhead",
            "Estimated Outside Cost",
            "Estimated Burden Cost",
            "Estimated Total Cost",
            "Actual Material Cost",
            "Actual Labor Cost",
            "Actual Fixed Overhead",
            "Actual Variable Overhead",
            "Actual Outside Cost",
            "Actual Burden Cost",
            "Actual Total Cost",
            "Warehouse"
        ])

        for row in rows:
            writer.writerow([
                str(value).strip() if isinstance(value, str) else value
                for value in row
            ])

        csv_content = output.getvalue().encode("utf-8-sig")
        output.close()

        credential = DefaultAzureCredential()
        account_url = f"https://{storage_account}.blob.core.windows.net"

        blob_service = BlobServiceClient(
            account_url=account_url,
            credential=credential
        )

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        unique_id = uuid.uuid4().hex[:8]

        blob_name = (
            f"production-orders/"
            f"item-{item_number}/"
            f"production-orders-{timestamp}-{unique_id}.csv"
        )

        blob_client = blob_service.get_blob_client(
            container=container_name,
            blob=blob_name
        )

        blob_client.upload_blob(
            csv_content,
            overwrite=False,
            content_settings=ContentSettings(
                content_type="text/csv; charset=utf-8"
            )
        )

        now = datetime.now(timezone.utc)
        starts_on = now - timedelta(minutes=5)
        expires_on = now + timedelta(minutes=15)

        delegation_key = blob_service.get_user_delegation_key(
            key_start_time=starts_on,
            key_expiry_time=expires_on
        )

        sas_token = generate_blob_sas(
            account_name=storage_account,
            container_name=container_name,
            blob_name=blob_name,
            user_delegation_key=delegation_key,
            permission=BlobSasPermissions(read=True),
            start=starts_on,
            expiry=expires_on
        )

        download_url = f"{blob_client.url}?{sas_token}"

        return func.HttpResponse(
            json.dumps({
                "connection": "Success",
                "view": "dbo.ESBProductionOrderView",
                "item_number": item_number,
                "exported_rows": len(rows),
                "file_name": blob_name.split("/")[-1],
                "container": container_name,
                "download_url": download_url,
                "link_expires_utc": expires_on.isoformat(),
                "message": "Production order CSV export created successfully."
            }, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception:
        return func.HttpResponse(
            json.dumps({
                "connection": "Failed",
                "error": "Production order export failed. Check Function App logs."
            }),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =========================================================
# 6. PURCHASE ORDER CSV EXPORT
# Exports historical purchase orders by vendor, PO number,
# or both. Includes header and line-level details.
# Historical cutoff: 2025-12-31.
# =========================================================

@app.route(
    route="erp-purchase-order-export",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_purchase_order_export(req: func.HttpRequest) -> func.HttpResponse:

    vendor_number = (req.params.get("vendor_number") or "").strip()
    po_number = (req.params.get("po_number") or "").strip()

    if not vendor_number and not po_number:
        return func.HttpResponse(
            json.dumps({
                "error": "Provide a vendor_number, po_number, or both."
            }),
            mimetype="application/json",
            status_code=400
        )

    if len(vendor_number) > 100:
        return func.HttpResponse(
            json.dumps({
                "error": "Vendor number cannot exceed 100 characters."
            }),
            mimetype="application/json",
            status_code=400
        )

    if len(po_number) > 100:
        return func.HttpResponse(
            json.dumps({
                "error": "Purchase order number cannot exceed 100 characters."
            }),
            mimetype="application/json",
            status_code=400
        )

    storage_account = os.environ.get("ERP_EXPORT_STORAGE_ACCOUNT")
    container_name = os.environ.get("ERP_EXPORT_CONTAINER")

    if not storage_account or not container_name:
        return func.HttpResponse(
            json.dumps({
                "error": "Export storage configuration is missing."
            }),
            mimetype="application/json",
            status_code=500
        )

    conn = None
    cursor = None

    try:
        server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
        database = "HARLAN_APP_0709"

        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )

        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        conditions = [
            "p.order_date < '2026-01-01'"
        ]

        parameters = {}

        if vendor_number:
            conditions.append(
                "LTRIM(RTRIM(p.vend_num)) = %(vendor_number)s"
            )
            parameters["vendor_number"] = vendor_number

        if po_number:
            conditions.append(
                "LTRIM(RTRIM(p.po_num)) = %(po_number)s"
            )
            parameters["po_number"] = po_number

        where_clause = " AND ".join(conditions)

        sql = f"""
            SELECT
                p.po_num,
                p.order_date,
                p.stat,
                p.vend_num,
                v.Name AS VendorName,
                p.vend_order,
                p.buyer,
                p.whse,
                p.terms_code,
                p.ship_code,
                p.po_cost,
                p.freight,
                p.sales_tax,
                l.PoLine,
                l.DerStat,
                l.DerItem,
                l.DerItemDescription,
                l.DerQuantity,
                l.DerQuantityUnitCode,
                l.DerUnitCostConv,
                l.DerExtendedAmountConv,
                l.DerTotalAmountConv,
                l.QtyReceivedConv,
                l.DerOpenQuantity,
                l.ItemRequiredDeliveryDateTime,
                l.CurrISOCurrCode,
                l.ProductionOrderRefID,
                l.ProductionOrderRevID,
                l.ProductionOrderDesc
            FROM dbo.po p
            INNER JOIN dbo.ESBPurchaseOrderLineView l
                ON p.po_num = l.PoNum
            LEFT JOIN dbo.ESBVendorView v
                ON LTRIM(RTRIM(p.vend_num)) =
                   LTRIM(RTRIM(v.VendNum))
            WHERE {where_clause}
            ORDER BY
                p.order_date DESC,
                p.po_num DESC,
                l.PoLine
        """

        cursor.execute(sql, parameters)
        rows = cursor.fetchall()

        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow([
            "Purchase Order Number",
            "Order Date",
            "PO Status",
            "Vendor Number",
            "Vendor Name",
            "Vendor Order Reference",
            "Buyer",
            "Warehouse",
            "Payment Terms",
            "Shipping Method",
            "PO Header Cost",
            "Freight",
            "Sales Tax",
            "PO Line",
            "Line Status",
            "Item Number",
            "Item Description",
            "Order Quantity",
            "Unit of Measure",
            "Unit Cost",
            "Extended Amount",
            "Line Total Amount",
            "Quantity Received",
            "Open Quantity",
            "Required Delivery Date",
            "Currency",
            "Production Order Reference",
            "Production Order Revision",
            "Production Order Description"
        ])

        for row in rows:
            writer.writerow([
                str(value).strip() if isinstance(value, str) else value
                for value in row
            ])

        csv_content = output.getvalue().encode("utf-8-sig")
        output.close()

        credential = DefaultAzureCredential()
        account_url = f"https://{storage_account}.blob.core.windows.net"

        blob_service = BlobServiceClient(
            account_url=account_url,
            credential=credential
        )

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        unique_id = uuid.uuid4().hex[:8]

        blob_name = (
            f"purchase-orders/"
            f"purchase-orders-{timestamp}-{unique_id}.csv"
        )

        blob_client = blob_service.get_blob_client(
            container=container_name,
            blob=blob_name
        )

        blob_client.upload_blob(
            csv_content,
            overwrite=False,
            content_settings=ContentSettings(
                content_type="text/csv; charset=utf-8"
            )
        )

        now = datetime.now(timezone.utc)
        starts_on = now - timedelta(minutes=5)
        expires_on = now + timedelta(minutes=15)

        delegation_key = blob_service.get_user_delegation_key(
            key_start_time=starts_on,
            key_expiry_time=expires_on
        )

        sas_token = generate_blob_sas(
            account_name=storage_account,
            container_name=container_name,
            blob_name=blob_name,
            user_delegation_key=delegation_key,
            permission=BlobSasPermissions(read=True),
            start=starts_on,
            expiry=expires_on
        )

        download_url = f"{blob_client.url}?{sas_token}"

        return func.HttpResponse(
            json.dumps({
                "connection": "Success",
                "view": "dbo.po + dbo.ESBPurchaseOrderLineView",
                "vendor_number": vendor_number or None,
                "po_number": po_number or None,
                "historical_cutoff": "2025-12-31",
                "exported_rows": len(rows),
                "file_name": blob_name.split("/")[-1],
                "container": container_name,
                "download_url": download_url,
                "link_expires_utc": expires_on.isoformat(),
                "message": "Historical purchase order CSV export created successfully."
            }, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception:
        logging.exception("Purchase Order CSV export failed")
        return func.HttpResponse(
            json.dumps({
                "connection": "Failed",
                "error": "Purchase order export failed. Check Function App logs."
            }),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()



# =========================================================
# 12. SHIPPING CSV EXPORT
# Exports historical shipping records by sales order,
# sales order line, customer PO, tracking number, or
# a combination of filters.
# Historical cutoff: 2025-12-31.
# One row per sales order release.
# =========================================================

@app.route(
    route="erp-shipping-export",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_shipping_export(req: func.HttpRequest) -> func.HttpResponse:

    sales_order = (req.params.get("sales_order") or "").strip()
    sales_order_line = (req.params.get("sales_order_line") or "").strip()
    customer_po = (req.params.get("customer_po") or "").strip()
    tracking_number = (req.params.get("tracking_number") or "").strip()

    if not any([
        sales_order,
        sales_order_line,
        customer_po,
        tracking_number
    ]):
        return func.HttpResponse(
            json.dumps({
                "error": (
                    "Provide at least one filter: sales_order, "
                    "sales_order_line, customer_po, or tracking_number."
                )
            }),
            mimetype="application/json",
            status_code=400
        )

    filters = {
        "sales_order": sales_order,
        "sales_order_line": sales_order_line,
        "customer_po": customer_po,
        "tracking_number": tracking_number
    }

    for field, value in filters.items():
        if len(value) > 250:
            return func.HttpResponse(
                json.dumps({
                    "error": f"{field} cannot exceed 250 characters."
                }),
                mimetype="application/json",
                status_code=400
            )

    storage_account = os.environ.get("ERP_EXPORT_STORAGE_ACCOUNT")
    container_name = os.environ.get("ERP_EXPORT_CONTAINER")

    if not storage_account or not container_name:
        return func.HttpResponse(
            json.dumps({
                "error": "Export storage configuration is missing."
            }),
            mimetype="application/json",
            status_code=500
        )

    conn = None
    cursor = None

    try:
        server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
        database = "HARLAN_APP_0709"

        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )

        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        conditions = [
            "c.ship_date IS NOT NULL",
            "c.ship_date < '2026-01-01'"
        ]

        parameters = {}

        if sales_order:
            conditions.append(
                "LTRIM(RTRIM(c.co_num)) = %(sales_order)s"
            )
            parameters["sales_order"] = sales_order

        if sales_order_line:
            conditions.append(
                """
                LTRIM(RTRIM(
                    CONCAT(
                        c.co_num,
                        c.co_line
                    )
                )) = %(sales_order_line)s
                """
            )
            parameters["sales_order_line"] = sales_order_line

        if customer_po:
            conditions.append(
                "LTRIM(RTRIM(h.cust_po)) = %(customer_po)s"
            )
            parameters["customer_po"] = customer_po

        if tracking_number:
            conditions.append(
                "h.UfcoOrderTrack LIKE %(tracking_number)s"
            )
            parameters["tracking_number"] = f"%{tracking_number}%"

        where_clause = " AND ".join(conditions)

        sql = f"""
            SELECT
                CONCAT(
                    c.co_num, '-',
                    c.co_line, '-',
                    c.co_release
                ) AS SalesOrderReleaseKey,

                c.co_num,
                c.co_line,
                c.co_release,

                h.cust_po,
                h.UfcoOrderTrack,

                a.name,
                a.[addr##1],
                a.[addr##2],
                a.[addr##3],
                a.[addr##4],
                a.city,
                a.state,
                a.zip,
                a.county,
                a.country,
                a.fax_num,

                cu.[phone##2],
                cu.UfCusFrtAcct,

                a.ship_to_email,

                c.Uf_coDeliveryService,
                c.Uf_coDeliveryTerm,
                c.Uf_coDeliveryCustAcct,

                c.ship_date,
                c.qty_shipped

            FROM dbo.coitem c

            INNER JOIN dbo.co h
                ON h.co_num = c.co_num

            INNER JOIN dbo.customer cu
                ON cu.cust_num = h.cust_num
                AND cu.cust_seq = h.cust_seq

            INNER JOIN dbo.custaddr a
                ON a.cust_num = cu.cust_num
                AND a.cust_seq = cu.cust_seq

            WHERE {where_clause}

            ORDER BY
                c.ship_date DESC,
                c.co_num DESC,
                c.co_line,
                c.co_release
        """

        cursor.execute(sql, parameters)
        rows = cursor.fetchall()

        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow([
            "Sales Order Release Key",
            "Sales Order Number",
            "Sales Order Line",
            "Release Number",
            "Customer PO",
            "Tracking Information",
            "Ship To Name",
            "Address 1",
            "Address 2",
            "Address 3",
            "Address 4",
            "City",
            "State",
            "ZIP",
            "County",
            "Country",
            "Fax",
            "Phone",
            "UPS Customer Freight Account",
            "Shipping Email",
            "Delivery Service",
            "Delivery Terms",
            "Customer Delivery Account",
            "Ship Date",
            "Quantity Shipped"
        ])

        for row in rows:
            writer.writerow([
                str(value).strip() if isinstance(value, str) else value
                for value in row
            ])

        csv_content = output.getvalue().encode("utf-8-sig")
        output.close()

        credential = DefaultAzureCredential()
        account_url = f"https://{storage_account}.blob.core.windows.net"

        blob_service = BlobServiceClient(
            account_url=account_url,
            credential=credential
        )

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        unique_id = uuid.uuid4().hex[:8]

        blob_name = (
            f"shipping/"
            f"shipping-{timestamp}-{unique_id}.csv"
        )

        blob_client = blob_service.get_blob_client(
            container=container_name,
            blob=blob_name
        )

        blob_client.upload_blob(
            csv_content,
            overwrite=False,
            content_settings=ContentSettings(
                content_type="text/csv; charset=utf-8"
            )
        )

        now = datetime.now(timezone.utc)
        starts_on = now - timedelta(minutes=5)
        expires_on = now + timedelta(minutes=15)

        delegation_key = blob_service.get_user_delegation_key(
            key_start_time=starts_on,
            key_expiry_time=expires_on
        )

        sas_token = generate_blob_sas(
            account_name=storage_account,
            container_name=container_name,
            blob_name=blob_name,
            user_delegation_key=delegation_key,
            permission=BlobSasPermissions(read=True),
            start=starts_on,
            expiry=expires_on
        )

        download_url = f"{blob_client.url}?{sas_token}"

        return func.HttpResponse(
            json.dumps({
                "connection": "Success",
                "source_tables": [
                    "dbo.coitem",
                    "dbo.co",
                    "dbo.customer",
                    "dbo.custaddr"
                ],
                "sales_order": sales_order or None,
                "sales_order_line": sales_order_line or None,
                "customer_po": customer_po or None,
                "tracking_number": tracking_number or None,
                "historical_cutoff": "2025-12-31",
                "date_field": "dbo.coitem.ship_date",
                "record_granularity": "One row per sales order release",
                "exported_rows": len(rows),
                "file_name": blob_name.split("/")[-1],
                "container": container_name,
                "download_url": download_url,
                "link_expires_utc": expires_on.isoformat(),
                "message": (
                    "Historical shipping CSV export created successfully."
                )
            }, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception:
        logging.exception("Shipping CSV export failed")
        return func.HttpResponse(
            json.dumps({
                "connection": "Failed",
                "error": (
                    "Shipping export failed. "
                    "Check Function App logs."
                )
            }),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()




# =========================================================
# 4. INVENTORY SEARCH (INCLUDES PRICING)
# =========================================================

@app.route(
    route="erp-inventory-search",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_inventory_search(req: func.HttpRequest) -> func.HttpResponse:
    search = (req.params.get("search") or "").strip()

    if len(search) < 2:
        return func.HttpResponse(
            json.dumps({"error": "Please provide at least two characters for inventory search."}),
            mimetype="application/json",
            status_code=400
        )
    if len(search) > 100:
        return func.HttpResponse(
            json.dumps({"error": "Search term cannot exceed 100 characters."}),
            mimetype="application/json",
            status_code=400
        )

    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"
    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )
        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT TOP (25)
                item, description, u_m, lead_time, qty_on_hand,
                Dealer, Distributor, Competitive, CLK_List, CLK_Net, OEM
            FROM dbo.AA_HGitems
            WHERE
                item IS NOT NULL
                AND (
                    LTRIM(RTRIM(item)) LIKE %(search)s
                    OR description LIKE %(search)s
                )
            ORDER BY item
        """, {"search": f"%{search}%"})

        rows = cursor.fetchall()
        inventory = [
            {
                "item": str(row[0]).strip() if row[0] else None,
                "description": row[1],
                "unit_of_measure": row[2],
                "lead_time": row[3],
                "quantity_on_hand": row[4],
                "dealer_price": row[5],
                "distributor_price": row[6],
                "competitive_price": row[7],
                "list_price": row[8],
                "net_price": row[9],
                "oem_price": row[10]
            }
            for row in rows
        ]

        result = {
            "connection": "Success",
            "view": "dbo.AA_HGitems",
            "search_term": search,
            "returned_rows": len(inventory),
            "inventory": inventory
        }
        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        return func.HttpResponse(
            json.dumps({"connection": "Failed", "error": str(e)}),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =========================================================
# 5. PRODUCTION ORDER SEARCH
# =========================================================

@app.route(
    route="erp-production-search",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_production_search(req: func.HttpRequest) -> func.HttpResponse:
    search = (req.params.get("search") or "").strip()

    if len(search) < 2:
        return func.HttpResponse(
            json.dumps({"error": "Please provide at least two characters for production search."}),
            mimetype="application/json",
            status_code=400
        )
    if len(search) > 100:
        return func.HttpResponse(
            json.dumps({"error": "Search term cannot exceed 100 characters."}),
            mimetype="application/json",
            status_code=400
        )

    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"
    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )
        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT TOP (25)
                Job, Suffix, Item, ItemDescription, Description,
                Status, StatusDesc, OrderQty, DueQty, ProducedQty,
                ItemUM, StartDate, EndDate, DueDate,
                EstMatlCost, EstLaborCost, EstFixOvhdCost,
                EstVarOvhdCost, EstOutsideCost, EstBurdenCost,
                EstTotalCost, ActMatlCost, ActLaborCost,
                ActFixOvhdCost, ActVarOvhdCost, ActOutsideCost,
                ActBurdenCost, ActTotalCost, WhseID
            FROM dbo.ESBProductionOrderView
            WHERE
                LTRIM(RTRIM(Job)) LIKE %(search)s
                OR LTRIM(RTRIM(Item)) LIKE %(search)s
                OR ItemDescription LIKE %(search)s
                OR Description LIKE %(search)s
                OR Status LIKE %(search)s
                OR StatusDesc LIKE %(search)s
            ORDER BY
                CASE WHEN DueDate IS NULL THEN 1 ELSE 0 END,
                DueDate, Job, Suffix
        """, {"search": f"%{search}%"})

        rows = cursor.fetchall()
        production_orders = [
            {
                "job_number": str(row[0]).strip() if row[0] else None,
                "job_suffix": row[1],
                "item": str(row[2]).strip() if row[2] else None,
                "item_description": row[3],
                "production_description": row[4],
                "status": row[5],
                "status_description": row[6],
                "order_quantity": row[7],
                "due_quantity": row[8],
                "produced_quantity": row[9],
                "unit_of_measure": row[10],
                "start_date": row[11],
                "end_date": row[12],
                "due_date": row[13],
                "estimated_material_cost": row[14],
                "estimated_labor_cost": row[15],
                "estimated_fixed_overhead": row[16],
                "estimated_variable_overhead": row[17],
                "estimated_outside_cost": row[18],
                "estimated_burden_cost": row[19],
                "estimated_total_cost": row[20],
                "actual_material_cost": row[21],
                "actual_labor_cost": row[22],
                "actual_fixed_overhead": row[23],
                "actual_variable_overhead": row[24],
                "actual_outside_cost": row[25],
                "actual_burden_cost": row[26],
                "actual_total_cost": row[27],
                "warehouse": row[28]
            }
            for row in rows
        ]

        result = {
            "connection": "Success",
            "view": "dbo.ESBProductionOrderView",
            "search_term": search,
            "returned_rows": len(production_orders),
            "production_orders": production_orders
        }
        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        return func.HttpResponse(
            json.dumps({"connection": "Failed", "error": str(e)}),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =========================================================
# 6. INVOICE SEARCH
# =========================================================

@app.route(
    route="erp-invoice-search",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_invoice_search(req: func.HttpRequest) -> func.HttpResponse:
    search = (req.params.get("search") or "").strip()

    if len(search) < 2:
        return func.HttpResponse(
            json.dumps({"error": "Please provide at least two characters for invoice search."}),
            mimetype="application/json",
            status_code=400
        )
    if len(search) > 100:
        return func.HttpResponse(
            json.dumps({"error": "Search term cannot exceed 100 characters."}),
            mimetype="application/json",
            status_code=400
        )

    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"
    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )
        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT TOP (25)
                InvNum, InvDate, ArtDescription, CustNum, Name,
                CoNum, CustPo, ArtDueDate, TotalAmount,
                ExtendedAmount, TaxAmount, DerStatus,
                BillingISOCurrCode
            FROM dbo.ESBInvoiceHeaderView
            WHERE
                LTRIM(RTRIM(InvNum)) LIKE %(search)s
                OR LTRIM(RTRIM(CustNum)) LIKE %(search)s
                OR Name LIKE %(search)s
                OR LTRIM(RTRIM(CoNum)) LIKE %(search)s
                OR CustPo LIKE %(search)s
            ORDER BY InvDate DESC, InvNum
        """, {"search": f"%{search}%"})

        rows = cursor.fetchall()
        invoices = [
            {
                "invoice_number": str(row[0]).strip() if row[0] else None,
                "invoice_date": row[1],
                "invoice_description": row[2],
                "customer_number": str(row[3]).strip() if row[3] else None,
                "customer_name": row[4],
                "sales_order": str(row[5]).strip() if row[5] else None,
                "customer_po": row[6],
                "due_date": row[7],
                "total_amount": row[8],
                "extended_amount": row[9],
                "tax_amount": row[10],
                "status": row[11],
                "currency": row[12]
            }
            for row in rows
        ]

        result = {
            "connection": "Success",
            "view": "dbo.ESBInvoiceHeaderView",
            "search_term": search,
            "returned_rows": len(invoices),
            "invoices": invoices
        }
        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        return func.HttpResponse(
            json.dumps({"connection": "Failed", "error": str(e)}),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =========================================================
# 7. TOP 10 HISTORICAL AR CUSTOMERS
# =========================================================

@app.route(
    route="erp-ar-top-customers",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_ar_top_customers(req: func.HttpRequest) -> func.HttpResponse:
    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"
    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )
        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT TOP (10)
                a.site_ref,
                a.customer_number,
                n.CustomerName,
                a.transaction_rows,
                a.current_balance,
                a.balance_1_to_30,
                a.balance_31_to_60,
                a.balance_61_to_90,
                a.balance_over_90,
                a.total_ar_balance
            FROM dbo.AI_HistoricalARCustomerSummary a
            OUTER APPLY
            (
                SELECT TOP (1)
                    LTRIM(RTRIM(c.Name)) AS CustomerName
                FROM dbo.ESBCustomerView c
                WHERE LTRIM(RTRIM(c.CustNum)) = a.customer_number
                  AND c.Name IS NOT NULL
                  AND LTRIM(RTRIM(c.Name)) <> ''
                ORDER BY
                    CASE WHEN c.CustSeq = 0 THEN 0 ELSE 1 END,
                    c.CustSeq
            ) n
            WHERE a.total_ar_balance > 0
            ORDER BY a.total_ar_balance DESC, a.customer_number
        """)

        rows = cursor.fetchall()
        customers = [
            {
                "rank": index + 1,
                "site": row[0],
                "customer_number": str(row[1]).strip() if row[1] else None,
                "customer_name": row[2],
                "transaction_rows": row[3],
                "aging_buckets": {
                    "current": row[4],
                    "1_to_30_days": row[5],
                    "31_to_60_days": row[6],
                    "61_to_90_days": row[7],
                    "over_90_days": row[8]
                },
                "total_ar_balance": row[9]
            }
            for index, row in enumerate(rows)
        ]

        result = {
            "connection": "Success",
            "report": "Top 10 Historical Accounts Receivable Customers",
            "as_of_date": "2025-12-31",
            "data_status": "Historical static snapshot",
            "summary_table": "dbo.AI_HistoricalARCustomerSummary",
            "returned_rows": len(customers),
            "customers": customers
        }
        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        return func.HttpResponse(
            json.dumps({
                "connection": "Failed",
                "report": "Top 10 Historical Accounts Receivable Customers",
                "error": str(e)
            }),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =========================================================
# 8. HISTORICAL AR CUSTOMER AGING SEARCH
# =========================================================

@app.route(
    route="erp-ar-customer-aging",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_ar_customer_aging(req: func.HttpRequest) -> func.HttpResponse:
    search = (req.params.get("search") or "").strip()

    if len(search) < 2:
        return func.HttpResponse(
            json.dumps({"error": "Please provide at least two characters for customer search."}),
            mimetype="application/json",
            status_code=400
        )
    if len(search) > 100:
        return func.HttpResponse(
            json.dumps({"error": "Search term cannot exceed 100 characters."}),
            mimetype="application/json",
            status_code=400
        )

    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"
    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )
        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        cursor.execute("""
            WITH MatchingCustomers AS
            (
                SELECT
                    LTRIM(RTRIM(c.CustNum)) AS CustomerNumber,
                    LTRIM(RTRIM(c.Name)) AS CustomerName,
                    ROW_NUMBER() OVER
                    (
                        PARTITION BY LTRIM(RTRIM(c.CustNum))
                        ORDER BY
                            CASE WHEN c.CustSeq = 0 THEN 0 ELSE 1 END,
                            c.CustSeq
                    ) AS RowNum
                FROM dbo.ESBCustomerView c
                WHERE
                    c.Name IS NOT NULL
                    AND LTRIM(RTRIM(c.Name)) <> ''
                    AND
                    (
                        c.Name LIKE %(search)s
                        OR LTRIM(RTRIM(c.CustNum)) LIKE %(search)s
                    )
            ),
            SelectedCustomers AS
            (
                SELECT CustomerNumber, CustomerName
                FROM MatchingCustomers
                WHERE RowNum = 1
            )
            SELECT TOP (25)
                a.site_ref,
                a.customer_number,
                c.CustomerName,
                a.transaction_rows,
                a.current_balance,
                a.balance_1_to_30,
                a.balance_31_to_60,
                a.balance_61_to_90,
                a.balance_over_90,
                a.total_ar_balance
            FROM dbo.AI_HistoricalARCustomerSummary a
            INNER JOIN SelectedCustomers c
                ON a.customer_number = c.CustomerNumber
            ORDER BY a.total_ar_balance DESC, a.customer_number
        """, {"search": f"%{search}%"})

        rows = cursor.fetchall()
        customers = [
            {
                "site": row[0],
                "customer_number": str(row[1]).strip() if row[1] else None,
                "customer_name": row[2],
                "transaction_rows": row[3],
                "aging_buckets": {
                    "current": row[4],
                    "1_to_30_days": row[5],
                    "31_to_60_days": row[6],
                    "61_to_90_days": row[7],
                    "over_90_days": row[8]
                },
                "total_ar_balance": row[9]
            }
            for row in rows
        ]

        result = {
            "connection": "Success",
            "report": "Historical Customer Accounts Receivable Aging",
            "as_of_date": "2025-12-31",
            "data_status": "Historical static snapshot",
            "summary_table": "dbo.AI_HistoricalARCustomerSummary",
            "search_term": search,
            "returned_rows": len(customers),
            "maximum_rows": 25,
            "customers": customers
        }
        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        return func.HttpResponse(
            json.dumps({
                "connection": "Failed",
                "report": "Historical Customer Accounts Receivable Aging",
                "error": str(e)
            }),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =========================================================
# 9. HISTORICAL AR AGING SUMMARY
# =========================================================

@app.route(
    route="erp-ar-aging-summary",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_ar_aging_summary(req: func.HttpRequest) -> func.HttpResponse:
    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"
    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )
        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT
                COUNT(*) AS CustomerCount,
                COALESCE(SUM(transaction_rows), 0) AS TransactionRows,
                COALESCE(SUM(current_balance), 0) AS AgeBal1,
                COALESCE(SUM(balance_1_to_30), 0) AS AgeBal2,
                COALESCE(SUM(balance_31_to_60), 0) AS AgeBal3,
                COALESCE(SUM(balance_61_to_90), 0) AS AgeBal4,
                COALESCE(SUM(balance_over_90), 0) AS AgeBal5,
                COALESCE(SUM(total_ar_balance), 0) AS TotalARBalance
            FROM dbo.AI_HistoricalARCustomerSummary
        """)

        row = cursor.fetchone()
        if not row:
            raise Exception("The AR summary query returned no results.")

        result = {
            "connection": "Success",
            "report": "Historical Accounts Receivable Aging",
            "as_of_date": "2025-12-31",
            "data_status": "Historical static snapshot",
            "summary_table": "dbo.AI_HistoricalARCustomerSummary",
            "customer_count": row[0],
            "transaction_rows": row[1],
            "aging_buckets": {
                "current": row[2],
                "1_to_30_days": row[3],
                "31_to_60_days": row[4],
                "61_to_90_days": row[5],
                "over_90_days": row[6]
            },
            "total_ar_balance": row[7],
            "unbucketed_balance": 0,
            "rows_with_no_age_date": 0
        }
        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        return func.HttpResponse(
            json.dumps({
                "connection": "Failed",
                "report": "Historical Accounts Receivable Aging",
                "error": str(e)
            }),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =========================================================
# 10. PURCHASE ORDER SEARCH
# =========================================================

@app.route(
    route="erp-purchase-order-search",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_purchase_order_search(req: func.HttpRequest) -> func.HttpResponse:
    search = (req.params.get("search") or "").strip()

    if len(search) < 2:
        return func.HttpResponse(
            json.dumps({"error": "Please provide at least two characters for purchase order search."}),
            mimetype="application/json",
            status_code=400
        )
    if len(search) > 100:
        return func.HttpResponse(
            json.dumps({"error": "Search term cannot exceed 100 characters."}),
            mimetype="application/json",
            status_code=400
        )

    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"
    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )
        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT TOP (50)
                PurchaseOrderType,
                PoNum,
                PoLine,
                DerStat,
                DerItem,
                DerItemDescription,
                DerQuantity,
                QtyReceivedConv,
                DerOpenQuantity,
                CASE
                    WHEN PurchaseOrderType = 'R'
                     AND QtyReceivedConv IS NOT NULL
                    THEN DerQuantity - QtyReceivedConv
                    ELSE NULL
                END AS CalculatedRemainingQuantity,
                DerQuantityUnitCode,
                DerUnitCostConv,
                DerExtendedAmountConv,
                DerTotalAmountConv,
                CurrISOCurrCode,
                ItemRequiredDeliveryDateTime,
                ReqNum,
                ReqLine,
                DerShipToLocation,
                DerShipToName,
                DerShipToAddr1,
                DerShipToAddr2,
                DerShipToAddr3,
                DerShipToAddr4,
                DerShipToCity,
                DerShipToState,
                DerShipToISOCountryCode,
                DerShipToZip,
                DerShipToContactName,
                DerShipToPhone,
                Incoterm,
                ProductionOrderRefID,
                ProductionOrderRevID,
                ProductionOrderDesc,
                ProductionOrderStat
            FROM dbo.AI_PurchaseOrderLineSearchView
            WHERE
                LTRIM(RTRIM(PoNum)) LIKE %(search)s
                OR LTRIM(RTRIM(DerItem)) LIKE %(search)s
                OR DerItemDescription LIKE %(search)s
            ORDER BY
                CASE WHEN ItemRequiredDeliveryDateTime IS NULL THEN 1 ELSE 0 END,
                ItemRequiredDeliveryDateTime,
                PoNum,
                PoLine
        """, {"search": f"%{search}%"})

        rows = cursor.fetchall()
        purchase_orders = [
            {
                "purchase_order_type": row[0],
                "purchase_order_number": str(row[1]).strip() if row[1] else None,
                "po_line": row[2],
                "status": row[3],
                "item_number": str(row[4]).strip() if row[4] else None,
                "item_description": row[5],
                "quantity_ordered": row[6],
                "quantity_received": row[7],
                "syteLine_open_quantity": row[8],
                "calculated_remaining_quantity": row[9],
                "unit_of_measure": row[10],
                "unit_cost": row[11],
                "extended_amount": row[12],
                "total_amount": row[13],
                "currency": row[14],
                "required_delivery_date": row[15],
                "requisition_number": row[16],
                "requisition_line": row[17],
                "ship_to": {
                    "location_type": row[18],
                    "name": row[19],
                    "address_1": row[20],
                    "address_2": row[21],
                    "address_3": row[22],
                    "address_4": row[23],
                    "city": row[24],
                    "state": row[25],
                    "country": row[26],
                    "postal_code": row[27],
                    "contact": row[28],
                    "phone": row[29]
                },
                "incoterm": row[30],
                "production_order": {
                    "reference": row[31],
                    "revision": row[32],
                    "description": row[33],
                    "status": row[34]
                }
            }
            for row in rows
        ]

        result = {
            "connection": "Success",
            "report": "Historical Purchase Order Line Search",
            "data_status": "Historical static snapshot",
            "source_view": "dbo.AI_PurchaseOrderLineSearchView",
            "search_term": search,
            "returned_rows": len(purchase_orders),
            "maximum_rows": 50,
            "purchase_orders": purchase_orders
        }
        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        return func.HttpResponse(
            json.dumps({
                "connection": "Failed",
                "report": "Historical Purchase Order Line Search",
                "error": str(e)
            }),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =========================================================
# 11. SHIPPING AND TRACKING SEARCH
# =========================================================

@app.route(
    route="erp-shipping-search",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_shipping_search(req: func.HttpRequest) -> func.HttpResponse:
    search = (req.params.get("search") or "").strip()

    if len(search) < 2:
        return func.HttpResponse(
            json.dumps({"error": "Please provide at least two characters for shipping search."}),
            mimetype="application/json",
            status_code=400
        )
    if len(search) > 100:
        return func.HttpResponse(
            json.dumps({"error": "Search term cannot exceed 100 characters."}),
            mimetype="application/json",
            status_code=400
        )

    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"
    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )
        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT TOP (50)
                CoNum_and_CoLine,
                co_Num,
                Co_Line,
                cust_po,
                UfcoOrderTrack,
                name,
                add1,
                add2,
                add3,
                add4,
                city,
                state,
                zip,
                county,
                country,
                phone2,
                ship_to_email,
                Uf_coDeliveryService,
                Uf_coDeliveryTerm
            FROM dbo.AA_ShippingView
            WHERE
                LTRIM(RTRIM(co_Num)) LIKE %(search)s
                OR LTRIM(RTRIM(CoNum_and_CoLine)) LIKE %(search)s
                OR LTRIM(RTRIM(cust_po)) LIKE %(search)s
                OR UfcoOrderTrack LIKE %(search)s
            ORDER BY co_Num DESC, Co_Line
        """, {"search": f"%{search}%"})

        rows = cursor.fetchall()
        shipments = [
            {
                "sales_order_line_key": row[0],
                "sales_order": str(row[1]).strip() if row[1] else None,
                "sales_order_line": str(row[2]).strip() if row[2] else None,
                "customer_po": str(row[3]).strip() if row[3] else None,
                "tracking_information": row[4],
                "ship_to": {
                    "name": row[5],
                    "address_1": row[6],
                    "address_2": row[7],
                    "address_3": row[8],
                    "address_4": row[9],
                    "city": row[10],
                    "state": row[11],
                    "postal_code": row[12],
                    "county": row[13],
                    "country": row[14],
                    "phone": row[15],
                    "email": row[16]
                },
                "delivery_service": row[17],
                "delivery_terms": row[18]
            }
            for row in rows
        ]

        result = {
            "connection": "Success",
            "report": "Historical Shipping and Tracking Search",
            "data_status": "Historical static snapshot",
            "as_of_date": "2025-12-31",
            "source_view": "dbo.AA_ShippingView",
            "search_term": search,
            "returned_rows": len(shipments),
            "maximum_rows": 50,
            "records_are_sales_order_lines": True,
            "shipments": shipments
        }
        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        return func.HttpResponse(
            json.dumps({
                "connection": "Failed",
                "report": "Historical Shipping and Tracking Search",
                "error": str(e)
            }),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()



# =========================================================
# 12. HISTORICAL MATERIAL TRANSACTION SEARCH
# =========================================================

@app.route(
    route="erp-material-transaction-search",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_material_transaction_search(req: func.HttpRequest) -> func.HttpResponse:

    item_number = (req.params.get("item_number") or "").strip()
    transaction_type = (req.params.get("transaction_type") or "").strip().upper()
    start_date = (req.params.get("start_date") or "").strip()
    end_date = (req.params.get("end_date") or "").strip()

    after_trans_date = (req.params.get("after_trans_date") or "").strip()
    after_trans_num = (req.params.get("after_trans_num") or "").strip()

    # -----------------------------------------------------
    # VALIDATE REQUIRED ITEM NUMBER
    # -----------------------------------------------------

    if not item_number:
        return func.HttpResponse(
            json.dumps({"error": "An exact item_number is required."}),
            mimetype="application/json",
            status_code=400
        )

    if len(item_number) > 30:
        return func.HttpResponse(
            json.dumps({"error": "Item number cannot exceed 30 characters."}),
            mimetype="application/json",
            status_code=400
        )

    if transaction_type and len(transaction_type) != 1:
        return func.HttpResponse(
            json.dumps({
                "error": "transaction_type must be a single character."
            }),
            mimetype="application/json",
            status_code=400
        )

    # -----------------------------------------------------
    # VALIDATE PAGE SIZE
    # -----------------------------------------------------

    try:
        page_size = int(req.params.get("page_size", "100"))

        if page_size < 1 or page_size > 100:
            raise ValueError()

    except (ValueError, TypeError):
        return func.HttpResponse(
            json.dumps({
                "error": "page_size must be an integer between 1 and 100."
            }),
            mimetype="application/json",
            status_code=400
        )

    # -----------------------------------------------------
    # VALIDATE DATE FILTERS
    # Dates use YYYY-MM-DD.
    # End date is inclusive.
    # -----------------------------------------------------

    start_datetime = None
    end_datetime_exclusive = None

    try:
        if start_date:
            start_datetime = datetime.strptime(
                start_date, "%Y-%m-%d"
            )

        if end_date:
            end_datetime_exclusive = (
                datetime.strptime(end_date, "%Y-%m-%d")
                + timedelta(days=1)
            )

        if start_date and end_date and start_date > end_date:
            raise ValueError("Start date cannot be after end date.")

    except ValueError as e:
        return func.HttpResponse(
            json.dumps({
                "error": str(e) if "cannot be after" in str(e)
                else "Dates must use YYYY-MM-DD format."
            }),
            mimetype="application/json",
            status_code=400
        )

    # -----------------------------------------------------
    # VALIDATE PAGINATION CURSOR
    # Both cursor values must be supplied together.
    # -----------------------------------------------------

    cursor_datetime = None
    cursor_transaction_number = None

    if bool(after_trans_date) != bool(after_trans_num):
        return func.HttpResponse(
            json.dumps({
                "error": (
                    "after_trans_date and after_trans_num "
                    "must be supplied together."
                )
            }),
            mimetype="application/json",
            status_code=400
        )

    if after_trans_date and after_trans_num:
        try:
            cursor_datetime = datetime.fromisoformat(after_trans_date)
            cursor_transaction_number = int(after_trans_num)

        except (ValueError, TypeError):
            return func.HttpResponse(
                json.dumps({
                    "error": (
                        "Invalid pagination cursor. Provide a valid "
                        "ISO transaction date and integer transaction number."
                    )
                }),
                mimetype="application/json",
                status_code=400
            )

    # -----------------------------------------------------
    # SQL CONNECTION
    # -----------------------------------------------------

    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"

    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )

        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        # -------------------------------------------------
        # BUILD PARAMETERIZED QUERY FILTERS
        # -------------------------------------------------

        where_conditions = [
            "mt.item = %(item_number)s",
            "mt.trans_date < '2026-01-01'"
        ]

        parameters = {
            "item_number": item_number
        }

        if transaction_type:
            where_conditions.append(
                "mt.trans_type = %(transaction_type)s"
            )
            parameters["transaction_type"] = transaction_type

        if start_datetime:
            where_conditions.append(
                "mt.trans_date >= %(start_date)s"
            )
            parameters["start_date"] = start_datetime

        if end_datetime_exclusive:
            where_conditions.append(
                "mt.trans_date < %(end_date)s"
            )
            parameters["end_date"] = end_datetime_exclusive

        if cursor_datetime is not None:
            where_conditions.append("""
                (
                    mt.trans_date > %(after_trans_date)s
                    OR (
                        mt.trans_date = %(after_trans_date)s
                        AND mt.trans_num > %(after_trans_num)s
                    )
                )
            """)

            parameters["after_trans_date"] = cursor_datetime
            parameters["after_trans_num"] = cursor_transaction_number

        where_clause = " AND ".join(where_conditions)

        # page_size is validated as an integer between 1 and 100.
        fetch_count = page_size + 1

        # -------------------------------------------------
        # QUERY MATERIAL TRANSACTIONS
        # Fetch one extra row to determine whether another
        # page is available.
        # -------------------------------------------------

        sql_query = f"""
            SELECT TOP ({fetch_count})
                mt.trans_num AS TransactionNumber,
                mt.trans_date AS TransactionDate,
                mt.trans_type AS TransactionType,
                mt.item AS Item,
                i.description AS ItemDescription,
                mt.whse AS Warehouse,
                mt.loc AS Location,
                mt.qty AS Quantity,
                mt.cost AS UnitCost,
                mt.matl_cost AS MaterialCost,
                mt.lbr_cost AS LaborCost,
                mt.fovhd_cost AS FixedOverheadCost,
                mt.vovhd_cost AS VariableOverheadCost,
                mt.out_cost AS OutsideCost,
                mt.ref_type AS ReferenceType,
                mt.ref_num AS ReferenceNumber,
                mt.ref_line_suf AS ReferenceLine,
                mt.ref_release AS ReferenceRelease,
                mt.lot AS Lot,
                mt.reason_code AS ReasonCode,
                mt.user_code AS UserCode,
                mt.wc AS WorkCenter,
                mt.document_num AS DocumentNumber,
                mt.backflush AS Backflush
            FROM dbo.matltran mt
            LEFT JOIN dbo.item i
                ON i.item = mt.item
            WHERE {where_clause}
            ORDER BY
                mt.trans_date,
                mt.trans_num
        """

        cursor.execute(sql_query, parameters)

        rows = cursor.fetchall()

        has_more = len(rows) > page_size
        returned_rows = rows[:page_size]

        # -------------------------------------------------
        # JSON VALUE CONVERSION HELPERS
        # -------------------------------------------------

        def json_number(value):
            if value is None:
                return None
            return float(value)

        def json_integer(value):
            if value is None:
                return None
            return int(value)

        # -------------------------------------------------
        # FORMAT RESPONSE RECORDS
        # Explicit numeric conversion prevents connector
        # schema validation errors.
        # -------------------------------------------------

        transactions = []

        for row in returned_rows:
            transactions.append({
                "transaction_number": (
                    str(row[0]) if row[0] is not None else None
                ),
                "transaction_date": row[1],
                "transaction_type": row[2].strip() if row[2] else None,
                "item_number": row[3].strip() if row[3] else None,
                "item_description": row[4],
                "warehouse": row[5].strip() if row[5] else None,
                "location": row[6].strip() if row[6] else None,
                "quantity": json_number(row[7]),
                "unit_cost": json_number(row[8]),
                "material_cost": json_number(row[9]),
                "labor_cost": json_number(row[10]),
                "fixed_overhead_cost": json_number(row[11]),
                "variable_overhead_cost": json_number(row[12]),
                "outside_cost": json_number(row[13]),
                "reference_type": row[14].strip() if row[14] else None,
                "reference_number": row[15].strip() if row[15] else None,
                "reference_line": json_integer(row[16]),
                "reference_release": json_integer(row[17]),
                "lot": row[18].strip() if row[18] else None,
                "reason_code": row[19].strip() if row[19] else None,
                "user_code": row[20].strip() if row[20] else None,
                "work_center": row[21].strip() if row[21] else None,
                "document_number": row[22].strip() if row[22] else None,
                "backflush": json_integer(row[23])
            })

        # -------------------------------------------------
        # BUILD NEXT-PAGE CURSOR
        # -------------------------------------------------

        next_cursor = None

        if has_more and returned_rows:
            last_row = returned_rows[-1]

            next_cursor = {
                "after_trans_date": last_row[1].isoformat(
                    sep=" ",
                    timespec="milliseconds"
                ),
                "after_trans_num": str(last_row[0])
            }

        # -------------------------------------------------
        # RETURN RESULTS
        # -------------------------------------------------

        result = {
            "connection": "Success",
            "report": "Historical Material Transaction Search",
            "data_status": "Historical static snapshot",
            "historical_cutoff": "2025-12-31",
            "source_table": "dbo.matltran",
            "item_number": item_number,
            "item_description": (
                returned_rows[0][4] if returned_rows else None
            ),
            "filters": {
                "transaction_type": transaction_type or None,
                "start_date": start_date or None,
                "end_date": end_date or None
            },
            "returned_rows": len(transactions),
            "page_size": page_size,
            "has_more": has_more,
            "next_cursor": next_cursor,
            "transactions": transactions
        }

        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        logging.exception(
            "Historical material transaction search failed."
        )

        return func.HttpResponse(
            json.dumps({
                "connection": "Failed",
                "report": "Historical Material Transaction Search",
                "error": str(e)
            }),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# 13. HISTORICAL MATERIAL TRANSACTION CSV EXPORT
#
# Exports all historical material transactions for one
# exact item number, with optional transaction type
# and date filters.
#
# Historical cutoff: 2025-12-31.
# Uses managed identity and private Blob Storage.
# Download link expires after 15 minutes.
# =========================================================

@app.route(
    route="erp-material-transaction-export",
    methods=["GET"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_material_transaction_export(req: func.HttpRequest) -> func.HttpResponse:

    item_number = (req.params.get("item_number") or "").strip()
    transaction_type = (req.params.get("transaction_type") or "").strip().upper()
    start_date = (req.params.get("start_date") or "").strip()
    end_date = (req.params.get("end_date") or "").strip()

    # -----------------------------------------------------
    # VALIDATE REQUIRED ITEM NUMBER
    # -----------------------------------------------------

    if not item_number:
        return func.HttpResponse(
            json.dumps({
                "error": "An exact item_number is required. Exporting all items is not permitted."
            }),
            mimetype="application/json",
            status_code=400
        )

    if len(item_number) > 30:
        return func.HttpResponse(
            json.dumps({
                "error": "Item number cannot exceed 30 characters."
            }),
            mimetype="application/json",
            status_code=400
        )

    # -----------------------------------------------------
    # VALIDATE TRANSACTION TYPE
    # -----------------------------------------------------

    if transaction_type and len(transaction_type) != 1:
        return func.HttpResponse(
            json.dumps({
                "error": "transaction_type must be a single character."
            }),
            mimetype="application/json",
            status_code=400
        )

    # -----------------------------------------------------
    # VALIDATE DATE FILTERS
    # Dates use YYYY-MM-DD.
    # End date is inclusive.
    # -----------------------------------------------------

    start_datetime = None
    end_datetime_exclusive = None

    try:
        if start_date:
            start_datetime = datetime.strptime(
                start_date, "%Y-%m-%d"
            )

        if end_date:
            end_datetime_exclusive = (
                datetime.strptime(end_date, "%Y-%m-%d")
                + timedelta(days=1)
            )

        if start_date and end_date and start_date > end_date:
            raise ValueError("Start date cannot be after end date.")

    except ValueError as e:
        return func.HttpResponse(
            json.dumps({
                "error": str(e) if "cannot be after" in str(e)
                else "Dates must use YYYY-MM-DD format."
            }),
            mimetype="application/json",
            status_code=400
        )

    # -----------------------------------------------------
    # VALIDATE BLOB STORAGE CONFIGURATION
    # -----------------------------------------------------

    storage_account = os.environ.get("ERP_EXPORT_STORAGE_ACCOUNT")
    container_name = os.environ.get("ERP_EXPORT_CONTAINER")

    if not storage_account or not container_name:
        return func.HttpResponse(
            json.dumps({
                "error": "Export storage configuration is missing."
            }),
            mimetype="application/json",
            status_code=500
        )

    conn = None
    cursor = None

    try:
        # -------------------------------------------------
        # CONNECT TO HISTORICAL SYTELINE DATABASE
        # -------------------------------------------------

        server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
        database = "HARLAN_APP_0709"

        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )

        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()

        # -------------------------------------------------
        # BUILD PARAMETERIZED FILTERS
        # -------------------------------------------------

        conditions = [
            "mt.item = %(item_number)s",
            "mt.trans_date < '2026-01-01'"
        ]

        parameters = {
            "item_number": item_number
        }

        if transaction_type:
            conditions.append(
                "mt.trans_type = %(transaction_type)s"
            )
            parameters["transaction_type"] = transaction_type

        if start_datetime:
            conditions.append(
                "mt.trans_date >= %(start_date)s"
            )
            parameters["start_date"] = start_datetime

        if end_datetime_exclusive:
            conditions.append(
                "mt.trans_date < %(end_date)s"
            )
            parameters["end_date"] = end_datetime_exclusive

        where_clause = " AND ".join(conditions)

        # -------------------------------------------------
        # QUERY ALL MATCHING MATERIAL TRANSACTIONS
        #
        # No TOP limit or pagination.
        # Every matching historical transaction is exported.
        # Zero and negative quantities are preserved.
        # -------------------------------------------------

        sql_query = f"""
            SELECT
                mt.trans_num AS TransactionNumber,
                mt.trans_date AS TransactionDate,
                mt.trans_type AS TransactionType,
                mt.item AS Item,
                i.description AS ItemDescription,
                mt.whse AS Warehouse,
                mt.loc AS Location,
                mt.qty AS Quantity,
                mt.cost AS UnitCost,
                mt.matl_cost AS MaterialCost,
                mt.lbr_cost AS LaborCost,
                mt.fovhd_cost AS FixedOverheadCost,
                mt.vovhd_cost AS VariableOverheadCost,
                mt.out_cost AS OutsideCost,
                mt.ref_type AS ReferenceType,
                mt.ref_num AS ReferenceNumber,
                mt.ref_line_suf AS ReferenceLine,
                mt.ref_release AS ReferenceRelease,
                mt.lot AS Lot,
                mt.reason_code AS ReasonCode,
                mt.user_code AS UserCode,
                mt.wc AS WorkCenter,
                mt.document_num AS DocumentNumber,
                mt.backflush AS Backflush
            FROM dbo.matltran mt
            LEFT JOIN dbo.item i
                ON i.item = mt.item
            WHERE {where_clause}
            ORDER BY
                mt.trans_date,
                mt.trans_num
        """

        cursor.execute(sql_query, parameters)
        rows = cursor.fetchall()

        # -------------------------------------------------
        # GENERATE CSV
        # -------------------------------------------------

        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow([
            "Transaction Number",
            "Transaction Date",
            "Transaction Type",
            "Item Number",
            "Item Description",
            "Warehouse",
            "Location",
            "Quantity",
            "Unit Cost",
            "Material Cost",
            "Labor Cost",
            "Fixed Overhead Cost",
            "Variable Overhead Cost",
            "Outside Cost",
            "Reference Type",
            "Reference Number",
            "Reference Line",
            "Reference Release",
            "Lot",
            "Reason Code",
            "User Code",
            "Work Center",
            "Document Number",
            "Backflush"
        ])

        for row in rows:
            writer.writerow([
                str(value).strip() if isinstance(value, str) else value
                for value in row
            ])

        csv_content = output.getvalue().encode("utf-8-sig")
        output.close()

        # -------------------------------------------------
        # UPLOAD CSV USING FUNCTION APP MANAGED IDENTITY
        # -------------------------------------------------

        credential = DefaultAzureCredential()

        account_url = (
            f"https://{storage_account}.blob.core.windows.net"
        )

        blob_service = BlobServiceClient(
            account_url=account_url,
            credential=credential
        )

        timestamp = datetime.now(timezone.utc).strftime(
            "%Y%m%d-%H%M%S"
        )

        unique_id = uuid.uuid4().hex[:8]

        # Do not put raw user-supplied item numbers into
        # the Blob path.
        blob_name = (
            f"material-transactions/"
            f"material-transactions-{timestamp}-{unique_id}.csv"
        )

        blob_client = blob_service.get_blob_client(
            container=container_name,
            blob=blob_name
        )

        blob_client.upload_blob(
            csv_content,
            overwrite=False,
            content_settings=ContentSettings(
                content_type="text/csv; charset=utf-8"
            )
        )

        # -------------------------------------------------
        # GENERATE TEMPORARY USER-DELEGATION SAS URL
        # -------------------------------------------------

        now = datetime.now(timezone.utc)
        starts_on = now - timedelta(minutes=5)
        expires_on = now + timedelta(minutes=15)

        delegation_key = blob_service.get_user_delegation_key(
            key_start_time=starts_on,
            key_expiry_time=expires_on
        )

        sas_token = generate_blob_sas(
            account_name=storage_account,
            container_name=container_name,
            blob_name=blob_name,
            user_delegation_key=delegation_key,
            permission=BlobSasPermissions(read=True),
            start=starts_on,
            expiry=expires_on
        )

        download_url = f"{blob_client.url}?{sas_token}"

        # -------------------------------------------------
        # RETURN EXPORT DETAILS
        # -------------------------------------------------

        result = {
            "connection": "Success",
            "report": "Historical Material Transaction CSV Export",
            "data_status": "Historical static snapshot",
            "historical_cutoff": "2025-12-31",
            "source_table": "dbo.matltran",
            "item_number": item_number,
            "item_description": (
                str(rows[0][4]).strip()
                if rows and rows[0][4] else None
            ),
            "filters": {
                "transaction_type": transaction_type or None,
                "start_date": start_date or None,
                "end_date": end_date or None
            },
            "exported_rows": len(rows),
            "file_name": blob_name.split("/")[-1],
            "container": container_name,
            "download_url": download_url,
            "link_expires_utc": expires_on.isoformat(),
            "message": (
                "Historical material transaction CSV export "
                "created successfully."
            )
        }

        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception:
        logging.exception(
            "Historical material transaction CSV export failed."
        )

        return func.HttpResponse(
            json.dumps({
                "connection": "Failed",
                "report": "Historical Material Transaction CSV Export",
                "error": (
                    "Material transaction export failed. "
                    "Check Function App logs."
                )
            }),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# 18. REUSABLE ERP REPORTING API (INITIAL DOMAIN: SALES)
# =========================================================

@app.route(
    route="erp-report",
    methods=["POST"],
    auth_level=func.AuthLevel.ANONYMOUS
)
@require_erp_access
def erp_report(req: func.HttpRequest) -> func.HttpResponse:
    """Run an approved, parameterized historical ERP report.

    Supported domains: sales, purchasing, and manufacturing.
    Sales group_by values: total, month, salesperson, salesperson_month,
    customer, customer_month, item, item_month, item_year, item_compare,
    and item_change.
    Purchasing group_by values: total, month, vendor, and vendor_month.
    Manufacturing group_by values: total, month, item, item_month,
    item_compare, item_change, status, backlog, and backlog_item.
    Dates are inclusive; historical data ends on 2025-12-31.
    """
    try:
        request_data = req.get_json()
        if not isinstance(request_data, dict):
            raise ValueError("The request body must be a JSON object.")
    except ValueError as exc:
        return func.HttpResponse(
            json.dumps({"error": str(exc)}),
            mimetype="application/json",
            status_code=400
        )
    except Exception:
        return func.HttpResponse(
            json.dumps({"error": "A valid JSON request body is required."}),
            mimetype="application/json",
            status_code=400
        )

    domain = str(request_data.get("domain", "sales")).strip().lower()
    if domain not in ("sales", "purchasing", "manufacturing"):
        return func.HttpResponse(
            json.dumps({
                "error": "Unsupported reporting domain.",
                "supported_domains": ["sales", "purchasing", "manufacturing"]
            }),
            mimetype="application/json",
            status_code=400
        )

    group_by = str(request_data.get("group_by", "month")).strip().lower()
    if domain == "sales":
        allowed_groupings = {
            "total": [],
            "month": ["sales_month"],
            "salesperson": ["salesperson", "salesperson_id"],
            "salesperson_month": ["sales_month", "salesperson", "salesperson_id"],
            "customer": ["customer_number", "customer_name"],
            "customer_month": ["customer_number", "customer_name", "sales_month"],
            "item": ["item", "item_description"],
            "item_month": ["item", "item_description", "sales_month"],
            "item_year": ["item", "item_description", "sales_year"],
            "item_compare": [],
            "item_change": []
        }
    elif domain == "purchasing":
        allowed_groupings = {
            "total": [],
            "month": ["purchase_month"],
            "vendor": ["vendor_number", "vendor_name"],
            "vendor_month": ["purchase_month", "vendor_number", "vendor_name"]
        }
    else:
        allowed_groupings = {
            "total": [], "month": ["production_month"],
            "item": ["item", "item_description"],
            "item_month": ["production_month"],
            "item_compare": [], "item_change": [],
            "status": ["mo_status", "production_category"],
            "backlog": ["mo_status", "production_category"],
            "backlog_item": ["item", "item_description", "mo_status"]
        }
    if group_by not in allowed_groupings:
        return func.HttpResponse(
            json.dumps({
                "error": "Unsupported group_by value.",
                "supported_group_by": list(allowed_groupings.keys())
            }),
            mimetype="application/json",
            status_code=400
        )

    historical_cutoff = datetime.strptime("2025-12-31", "%Y-%m-%d").date()
    snapshot_groups = (domain == "manufacturing" and group_by in (
        "status", "backlog", "backlog_item"
    ))
    year_comparison_groups = (
        (domain == "manufacturing" and group_by in ("item_compare", "item_change"))
        or (domain == "sales" and group_by in ("item_compare", "item_change"))
    )

    if snapshot_groups:
        start_date = None
        end_date = None
    elif year_comparison_groups:
        base_year = request_data.get("base_year", 2024)
        comparison_year = request_data.get("comparison_year", 2025)
        try:
            base_year = int(base_year)
            comparison_year = int(comparison_year)
        except (TypeError, ValueError):
            return func.HttpResponse(
                json.dumps({"error": "base_year and comparison_year must be four-digit years."}),
                mimetype="application/json", status_code=400
            )
        if not (2004 <= base_year <= 2025 and 2004 <= comparison_year <= 2025):
            return func.HttpResponse(
                json.dumps({"error": "Comparison years must be between 2004 and 2025."}),
                mimetype="application/json", status_code=400
            )
        start_date = datetime(base_year, 1, 1).date()
        end_date = datetime(comparison_year, 12, 31).date()
        if base_year >= comparison_year:
            return func.HttpResponse(
                json.dumps({"error": "base_year must be earlier than comparison_year."}),
                mimetype="application/json", status_code=400
            )
    else:
        start_date_text = request_data.get("start_date")
        end_date_text = request_data.get("end_date")
        if not start_date_text or not end_date_text:
            return func.HttpResponse(
                json.dumps({"error": "Both start_date and end_date are required (YYYY-MM-DD)."}),
                mimetype="application/json", status_code=400
            )
        try:
            start_date = datetime.strptime(str(start_date_text), "%Y-%m-%d").date()
            end_date = datetime.strptime(str(end_date_text), "%Y-%m-%d").date()
        except (TypeError, ValueError):
            return func.HttpResponse(
                json.dumps({"error": "Dates must use the YYYY-MM-DD format."}),
                mimetype="application/json", status_code=400
            )
        if start_date > end_date:
            return func.HttpResponse(
                json.dumps({"error": "start_date cannot be later than end_date."}),
                mimetype="application/json", status_code=400
            )
        if end_date > historical_cutoff:
            return func.HttpResponse(
                json.dumps({
                    "error": "The reporting period cannot extend beyond the historical cutoff.",
                    "historical_cutoff": "2025-12-31"
                }),
                mimetype="application/json", status_code=400
            )

    salesperson_id = request_data.get("salesperson_id")
    if salesperson_id is not None:
        salesperson_id = str(salesperson_id).strip()
        if not salesperson_id or len(salesperson_id) > 20:
            return func.HttpResponse(
                json.dumps({"error": "salesperson_id must be a non-empty value of 20 characters or fewer."}),
                mimetype="application/json",
                status_code=400
            )

    customer_number = request_data.get("customer_number")
    if customer_number is not None:
        customer_number = str(customer_number).strip()
        if not customer_number or len(customer_number) > 50:
            return func.HttpResponse(
                json.dumps({"error": "customer_number must be a non-empty value of 50 characters or fewer."}),
                mimetype="application/json",
                status_code=400
            )

    vendor_number = request_data.get("vendor_number")
    if vendor_number is not None:
        vendor_number = str(vendor_number).strip()
        if not vendor_number or len(vendor_number) > 50:
            return func.HttpResponse(
                json.dumps({"error": "vendor_number must be a non-empty value of 50 characters or fewer."}),
                mimetype="application/json",
                status_code=400
            )

    # Manufacturing reports are isolated from the existing Sales and Purchasing
    # branches. Production uses posted job movement transactions at the highest
    # operation number in the current routing snapshot; backlog uses MO headers.
    if domain == "manufacturing":
        item_number = request_data.get("item_number")
        if item_number is not None:
            item_number = str(item_number).strip()
            if not item_number or len(item_number) > 50:
                return func.HttpResponse(
                    json.dumps({"error": "item_number must be a non-empty value of 50 characters or fewer."}),
                    mimetype="application/json", status_code=400
                )

        try:
            top = int(request_data.get("top", 25))
        except (TypeError, ValueError):
            return func.HttpResponse(
                json.dumps({"error": "top must be an integer between 1 and 100."}),
                mimetype="application/json", status_code=400
            )
        if top < 1 or top > 100:
            return func.HttpResponse(
                json.dumps({"error": "top must be an integer between 1 and 100."}),
                mimetype="application/json", status_code=400
            )

        # Offset pagination is currently used by the backlog_item snapshot report.
        # Keep the existing behavior of every other report unchanged.
        offset = 0
        if group_by == "backlog_item":
            try:
                offset = int(request_data.get("offset", 0))
            except (TypeError, ValueError):
                return func.HttpResponse(
                    json.dumps({"error": "offset must be a nonnegative integer."}),
                    mimetype="application/json", status_code=400
                )
            if offset < 0:
                return func.HttpResponse(
                    json.dumps({"error": "offset must be a nonnegative integer."}),
                    mimetype="application/json", status_code=400
                )

        if group_by == "item_month" and not item_number:
            return func.HttpResponse(
                json.dumps({"error": "item_number is required for item_month."}),
                mimetype="application/json", status_code=400
            )
        if group_by == "item_compare" and not item_number:
            return func.HttpResponse(
                json.dumps({"error": "item_number is required for item_compare."}),
                mimetype="application/json", status_code=400
            )

        final_operation_cte = """
            WITH FinalOperation AS
            (
                SELECT job, suffix, MAX(oper_num) AS FinalOperNum
                FROM dbo.jobroute
                GROUP BY job, suffix
            ), Production AS
            (
                SELECT
                    j.item AS ItemNumber,
                    COALESCE(i.description, '') AS ItemDescription,
                    t.job, t.suffix, t.trans_date AS ProductionDate,
                    t.qty_complete AS QtyComplete,
                    t.qty_moved AS QtyMoved
                FROM dbo.jobtran t
                INNER JOIN FinalOperation f
                    ON f.job = t.job AND f.suffix = t.suffix
                   AND f.FinalOperNum = t.oper_num
                INNER JOIN dbo.job j
                    ON j.job = t.job AND j.suffix = t.suffix AND j.type = 'J'
                LEFT JOIN dbo.item i ON i.item = j.item
                WHERE t.trans_type = 'M'
                  AND t.trans_class = 'J'
                  AND t.posted = 1
                  AND t.trans_date >= %(start_date)s
                  AND t.trans_date < DATEADD(day, 1, %(end_date)s)
                  AND j.item <> 'REWORK'
                  AND (%(item_number)s IS NULL OR j.item = %(item_number)s)
            )
        """

        if group_by in ("status", "backlog", "backlog_item"):
            if group_by == "status":
                manufacturing_query = """
                    SELECT
                        j.stat AS MOStatus,
                        CASE WHEN j.item = 'REWORK' THEN 'REWORK' ELSE 'Normal Product' END AS ProductionCategory,
                        COUNT_BIG(*) AS MOCount,
                        SUM(ISNULL(j.qty_released, 0)) AS QtyReleased,
                        SUM(ISNULL(j.qty_complete, 0)) AS QtyComplete,
                        SUM(ISNULL(j.qty_released, 0) - ISNULL(j.qty_complete, 0)) AS RemainingQty
                    FROM dbo.job j
                    WHERE j.type = 'J'
                    GROUP BY j.stat, CASE WHEN j.item = 'REWORK' THEN 'REWORK' ELSE 'Normal Product' END
                    ORDER BY ProductionCategory, MOStatus
                """
            else:
                backlog_filter = "AND j.stat IN ('R', 'F')"
                item_filter = "AND (%(item_number)s IS NULL OR j.item = %(item_number)s)"
                if group_by == "backlog":
                    manufacturing_query = f"""
                        SELECT
                            j.stat AS MOStatus,
                            CASE WHEN j.item = 'REWORK' THEN 'REWORK' ELSE 'Normal Product' END AS ProductionCategory,
                            COUNT_BIG(*) AS MOCount,
                            SUM(ISNULL(j.qty_released, 0)) AS QtyReleased,
                            SUM(ISNULL(j.qty_complete, 0)) AS QtyComplete,
                            SUM(ISNULL(j.qty_released, 0) - ISNULL(j.qty_complete, 0)) AS RemainingQty
                        FROM dbo.job j
                        WHERE j.type = 'J' {backlog_filter}
                        GROUP BY j.stat, CASE WHEN j.item = 'REWORK' THEN 'REWORK' ELSE 'Normal Product' END
                        HAVING SUM(ISNULL(j.qty_released, 0) - ISNULL(j.qty_complete, 0)) > 0
                        ORDER BY ProductionCategory, MOStatus
                    """
                else:
                    manufacturing_query = f"""
                        SELECT
                            j.item AS ItemNumber,
                            COALESCE(i.description, '') AS ItemDescription,
                            j.stat AS MOStatus,
                            COUNT_BIG(*) AS MOCount,
                            SUM(ISNULL(j.qty_released, 0)) AS QtyReleased,
                            SUM(ISNULL(j.qty_complete, 0)) AS QtyComplete,
                            SUM(ISNULL(j.qty_released, 0) - ISNULL(j.qty_complete, 0)) AS RemainingQty
                        FROM dbo.job j
                        LEFT JOIN dbo.item i ON i.item = j.item
                        WHERE j.type = 'J' {backlog_filter}
                          AND j.item <> 'REWORK' {item_filter}
                        GROUP BY j.item, i.description, j.stat
                        HAVING SUM(ISNULL(j.qty_released, 0) - ISNULL(j.qty_complete, 0)) > 0
                        ORDER BY RemainingQty DESC, j.item, j.stat
                        OFFSET %(offset)s ROWS
                        FETCH NEXT %(top)s ROWS ONLY
                    """
        else:
            if group_by == "total":
                select_sql = """
                    SELECT COUNT_BIG(*) AS FinalOperationTransactions,
                           COUNT(DISTINCT CONCAT(job, '-', suffix)) AS MOCount,
                           SUM(CASE WHEN QtyComplete > 0 THEN QtyComplete ELSE 0 END) AS PositiveQtyComplete,
                           SUM(CASE WHEN QtyComplete < 0 THEN QtyComplete ELSE 0 END) AS ReversedQtyComplete,
                           SUM(QtyComplete) AS NetQtyComplete,
                           SUM(QtyMoved) AS NetQtyMoved
                    FROM Production
                """
            elif group_by == "month":
                select_sql = """
                    SELECT CONVERT(char(7), ProductionDate, 126) AS ProductionMonth,
                           COUNT_BIG(*) AS FinalOperationTransactions,
                           COUNT(DISTINCT CONCAT(job, '-', suffix)) AS MOCount,
                           SUM(CASE WHEN QtyComplete > 0 THEN QtyComplete ELSE 0 END) AS PositiveQtyComplete,
                           SUM(CASE WHEN QtyComplete < 0 THEN QtyComplete ELSE 0 END) AS ReversedQtyComplete,
                           SUM(QtyComplete) AS NetQtyComplete,
                           SUM(QtyMoved) AS NetQtyMoved
                    FROM Production
                    GROUP BY CONVERT(char(7), ProductionDate, 126)
                    ORDER BY ProductionMonth
                """
            elif group_by in ("item", "item_month"):
                month_dimension = ", CONVERT(char(7), ProductionDate, 126) AS ProductionMonth" if group_by == "item_month" else ""
                group_dimensions = "ItemNumber, ItemDescription, CONVERT(char(7), ProductionDate, 126)" if group_by == "item_month" else "ItemNumber, ItemDescription"
                order_dimensions = "ProductionMonth, NetQtyComplete DESC" if group_by == "item_month" else "NetQtyComplete DESC, ItemNumber"
                top_clause = "" if group_by == "item_month" else f"TOP ({top}) "
                select_sql = f"""
                    SELECT {top_clause}ItemNumber, ItemDescription{month_dimension},
                           COUNT_BIG(*) AS FinalOperationTransactions,
                           COUNT(DISTINCT CONCAT(job, '-', suffix)) AS MOCount,
                           SUM(CASE WHEN QtyComplete > 0 THEN QtyComplete ELSE 0 END) AS PositiveQtyComplete,
                           SUM(CASE WHEN QtyComplete < 0 THEN QtyComplete ELSE 0 END) AS ReversedQtyComplete,
                           SUM(QtyComplete) AS NetQtyComplete,
                           SUM(QtyMoved) AS NetQtyMoved
                    FROM Production
                    GROUP BY {group_dimensions}
                    ORDER BY {order_dimensions}
                """
            elif group_by == "item_compare":
                select_sql = """
                    SELECT YEAR(ProductionDate) AS ProductionYear,
                           COUNT(DISTINCT CONCAT(job, '-', suffix)) AS MOCount,
                           SUM(QtyComplete) AS NetQtyComplete,
                           CAST(SUM(QtyComplete) / NULLIF(COUNT(DISTINCT CONCAT(job, '-', suffix)), 0) AS decimal(18,2)) AS AvgQtyPerMO
                    FROM Production
                    WHERE YEAR(ProductionDate) IN (%(base_year)s, %(comparison_year)s)
                    GROUP BY YEAR(ProductionDate)
                    ORDER BY ProductionYear
                """
            else:  # item_change
                select_sql = """
                    , ProductTotals AS
                    (
                        SELECT ItemNumber, MAX(ItemDescription) AS ItemDescription,
                               SUM(CASE WHEN YEAR(ProductionDate) = %(base_year)s THEN QtyComplete ELSE 0 END) AS QtyBaseYear,
                               SUM(CASE WHEN YEAR(ProductionDate) = %(comparison_year)s THEN QtyComplete ELSE 0 END) AS QtyComparisonYear
                        FROM Production
                        GROUP BY ItemNumber
                    ), Changes AS
                    (
                        SELECT *, QtyComparisonYear - QtyBaseYear AS QuantityChange,
                               CAST((QtyComparisonYear - QtyBaseYear) * 100.0 / NULLIF(QtyBaseYear, 0) AS decimal(10,2)) AS PercentChange
                        FROM ProductTotals
                    ), Ranked AS
                    (
                        SELECT *, CASE WHEN QuantityChange >= 0 THEN 'Increase' ELSE 'Decrease' END AS ChangeType,
                               ROW_NUMBER() OVER (PARTITION BY CASE WHEN QuantityChange >= 0 THEN 'Increase' ELSE 'Decrease' END
                                                  ORDER BY CASE WHEN QuantityChange >= 0 THEN QuantityChange END DESC,
                                                           CASE WHEN QuantityChange < 0 THEN QuantityChange END ASC) AS ChangeRank
                        FROM Changes
                    )
                    SELECT ChangeType, ChangeRank, ItemNumber, ItemDescription, QtyBaseYear, QtyComparisonYear, QuantityChange, PercentChange
                    FROM Ranked WHERE ChangeRank <= %(top)s
                    ORDER BY ChangeType, ChangeRank
                """
            manufacturing_query = final_operation_cte + select_sql

        server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
        database = "HARLAN_APP_0709"
        conn = None
        cursor = None
        try:
            connection_string = (
                f"Server={server},1433;"
                f"Database={database};"
                "Authentication=ActiveDirectoryMSI;"
                "Encrypt=yes;"
                "TrustServerCertificate=no;"
            )
            conn = mssql_python.connect(connection_string)
            cursor = conn.cursor()
            if group_by in ("status", "backlog"):
                params = {}
            elif group_by == "backlog_item":
                params = {"item_number": item_number, "offset": offset, "top": top}
            elif group_by == "item_change":
                params = {
                    "start_date": start_date, "end_date": end_date,
                    "item_number": item_number, "top": top,
                    "base_year": base_year, "comparison_year": comparison_year
                }
            elif group_by == "item_compare":
                params = {
                    "start_date": start_date, "end_date": end_date,
                    "item_number": item_number,
                    "base_year": base_year, "comparison_year": comparison_year
                }
            else:
                params = {
                    "start_date": start_date, "end_date": end_date,
                    "item_number": item_number, "top": top
                }
            cursor.execute(manufacturing_query, params)
            fetched_rows = cursor.fetchall()

            if group_by == "total":
                columns = ["final_operation_transactions", "mo_count", "positive_qty_complete",
                           "reversed_qty_complete", "net_qty_complete", "net_qty_moved"]
            elif group_by == "month":
                columns = ["production_month", "final_operation_transactions", "mo_count",
                           "positive_qty_complete", "reversed_qty_complete", "net_qty_complete", "net_qty_moved"]
            elif group_by == "item":
                columns = ["item", "item_description", "final_operation_transactions", "mo_count",
                           "positive_qty_complete", "reversed_qty_complete", "net_qty_complete", "net_qty_moved"]
            elif group_by == "item_month":
                columns = ["item", "item_description", "production_month", "final_operation_transactions",
                           "mo_count", "positive_qty_complete", "reversed_qty_complete", "net_qty_complete", "net_qty_moved"]
            elif group_by == "item_compare":
                columns = ["production_year", "mo_count", "net_qty_complete", "avg_qty_per_mo"]
            elif group_by == "item_change":
                columns = ["change_type", "change_rank", "item", "item_description",
                           "qty_base_year", "qty_comparison_year", "quantity_change", "percent_change"]
            elif group_by == "status":
                columns = ["mo_status", "production_category", "mo_count", "qty_released", "qty_complete", "remaining_qty"]
            elif group_by == "backlog":
                columns = ["mo_status", "production_category", "mo_count", "qty_released", "qty_complete", "remaining_qty"]
            else:
                columns = ["item", "item_description", "mo_status", "mo_count",
                           "qty_released", "qty_complete", "remaining_qty"]

            manufacturing_rows = [dict(zip(columns, row)) for row in fetched_rows]
            totals = None
            if group_by in ("status", "backlog"):
                totals = {
                    "mo_count": sum(int(r.get("mo_count") or 0) for r in manufacturing_rows),
                    "qty_released": sum((r.get("qty_released") or 0) for r in manufacturing_rows),
                    "qty_complete": sum((r.get("qty_complete") or 0) for r in manufacturing_rows),
                    "remaining_qty": sum((r.get("remaining_qty") or 0) for r in manufacturing_rows)
                }
            elif group_by == "total":
                totals = manufacturing_rows[0] if manufacturing_rows else {}

            result = {
                "status": "success",
                "report": "Historical Manufacturing",
                "domain": "manufacturing",
                "data_status": "Historical static snapshot",
                "historical_cutoff": "2025-12-31",
                "source": (["dbo.job", "dbo.item"] if snapshot_groups else
                           ["dbo.jobtran", "dbo.jobroute", "dbo.job", "dbo.item"]),
                "period": (None if snapshot_groups else {
                    "start_date": start_date.isoformat(), "end_date": end_date.isoformat()
                }),
                "group_by": group_by,
                "filters": {
                    "item_number": item_number,
                    "base_year": base_year if year_comparison_groups else None,
                    "comparison_year": comparison_year if year_comparison_groups else None,
                    "top": top,
                    "offset": offset if group_by == "backlog_item" else None
                },
                "definitions": {
                    "net_qty_complete": "Net qty_complete from posted SyteLine job movement transactions at the highest operation number in the current job routing.",
                    "mo_count": "Distinct job and suffix combinations with qualifying records in the selected period or snapshot.",
                    "remaining_qty": "MO header qty_released minus qty_complete. This is not necessarily customer demand.",
                    "production_category": "REWORK is reported separately from normal products.",
                    "production_method_caveat": "Production uses the current routing snapshot to identify the highest operation. Historical routing changes may affect classification. Seven 2025 job/suffix groups had transactions but no matching current job/jobroute records and are excluded from this measure.",
                    "scrap_caveat": "No scrap was recorded in the jobtran, job, or jobroute fields examined; this is not proof that no scrap occurred."
                },
                "returned_groups": len(manufacturing_rows),
                "totals": totals,
                "rows": manufacturing_rows
            }
            if group_by == "item_compare":
                result["comparison"] = {"base_year": base_year, "comparison_year": comparison_year}
            if group_by == "item_change":
                result["comparison"] = {"base_year": base_year, "comparison_year": comparison_year,
                                        "ranking": "Top increases and decreases by absolute unit change; each direction is ranked separately."}
            return func.HttpResponse(
                json.dumps(result, default=str, indent=2),
                mimetype="application/json", status_code=200
            )
        except Exception:
            logging.exception("Historical ERP manufacturing report failed.")
            return func.HttpResponse(
                json.dumps({"status": "failed", "report": "Historical Manufacturing",
                            "error": "The reporting request failed. Check Function App logs for details."}),
                mimetype="application/json", status_code=500
            )
        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()

    # Purchasing uses an allowlisted grouping set and PO header values.
    # This branch deliberately does not join PO lines, preventing line-level
    # duplication and using SyteLine's stored header PO cost as the measure.
    if domain == "purchasing":
        purchasing_dimension_sql = {
            "purchase_month": "CONVERT(char(7), PurchaseDate, 126)",
            "vendor_number": "VendorNumber",
            "vendor_name": "VendorName"
        }
        purchasing_dimensions = allowed_groupings[group_by]
        purchasing_select_sql = (
            ",\n                ".join(
                f"{purchasing_dimension_sql[name]} AS {name}"
                for name in purchasing_dimensions
            ) + ","
            if purchasing_dimensions else ""
        )
        purchasing_group_sql = (
            "GROUP BY " + ", ".join(
                purchasing_dimension_sql[name] for name in purchasing_dimensions
            )
            if purchasing_dimensions else ""
        )
        purchasing_order_sql = (
            "ORDER BY " + ", ".join(
                purchasing_dimension_sql[name] for name in purchasing_dimensions
            )
            if purchasing_dimensions else ""
        )

        purchasing_query = f"""
            WITH Vendors AS
            (
                SELECT
                    LTRIM(RTRIM(v.vend_num)) AS VendorNumber,
                    MAX(v.Name) AS VendorName
                FROM dbo.VendorView v
                GROUP BY LTRIM(RTRIM(v.vend_num))
            ),
            PurchaseOrders AS
            (
                SELECT
                    p.po_num AS PONumber,
                    p.order_date AS PurchaseDate,
                    LTRIM(RTRIM(p.vend_num)) AS VendorNumber,
                    COALESCE(NULLIF(LTRIM(RTRIM(v.VendorName)), ''), 'Unknown vendor') AS VendorName,
                    ISNULL(p.po_cost, 0) AS PurchasingDollars
                FROM dbo.po p
                LEFT JOIN Vendors v
                    ON v.VendorNumber = LTRIM(RTRIM(p.vend_num))
                WHERE p.type = 'R'
                  AND p.order_date >= %(start_date)s
                  AND p.order_date < DATEADD(day, 1, %(end_date)s)
                  AND (%(vendor_number)s IS NULL
                       OR LTRIM(RTRIM(p.vend_num)) = %(vendor_number)s)
            )
            SELECT
                {purchasing_select_sql}
                COUNT_BIG(DISTINCT PONumber) AS PurchaseOrderCount,
                SUM(PurchasingDollars) AS PurchasingDollars
            FROM PurchaseOrders
            {purchasing_group_sql}
            {purchasing_order_sql}
        """

        server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
        database = "HARLAN_APP_0709"
        conn = None
        cursor = None
        try:
            connection_string = (
                f"Server={server},1433;"
                f"Database={database};"
                "Authentication=ActiveDirectoryMSI;"
                "Encrypt=yes;"
                "TrustServerCertificate=no;"
            )
            conn = mssql_python.connect(connection_string)
            cursor = conn.cursor()
            cursor.execute(purchasing_query, {
                "start_date": start_date,
                "end_date": end_date,
                "vendor_number": vendor_number
            })
            fetched_rows = cursor.fetchall()

            purchasing_rows = []
            for row in fetched_rows:
                output_row = {}
                index = 0
                for dimension in purchasing_dimensions:
                    output_row[dimension] = row[index]
                    index += 1
                output_row["purchase_order_count"] = int(row[index] or 0)
                output_row["purchasing_dollars"] = row[index + 1] or 0
                purchasing_rows.append(output_row)

            totals = {
                "purchase_order_count": sum(r["purchase_order_count"] for r in purchasing_rows),
                "purchasing_dollars": sum((r["purchasing_dollars"] for r in purchasing_rows), 0)
            }

            result = {
                "status": "success",
                "report": "Historical Purchasing",
                "domain": "purchasing",
                "data_status": "Historical static snapshot",
                "historical_cutoff": "2025-12-31",
                "source": ["dbo.po", "dbo.VendorView"],
                "period": {
                    "start_date": start_date.isoformat(),
                    "end_date": end_date.isoformat()
                },
                "group_by": group_by,
                "filters": {
                    "vendor_number": vendor_number
                },
                "definitions": {
                    "purchase_order_count": "Count of distinct regular purchase orders (PO type R).",
                    "purchasing_dollars": "Sum of the stored SyteLine PO header po_cost values. This is not a cash-paid or AP-vouchered measure. Blanket POs are excluded."
                },
                "returned_groups": len(purchasing_rows),
                "totals": totals,
                "rows": purchasing_rows
            }
            return func.HttpResponse(
                json.dumps(result, default=str, indent=2),
                mimetype="application/json",
                status_code=200
            )
        except Exception:
            logging.exception("Historical ERP purchasing report failed.")
            return func.HttpResponse(
                json.dumps({
                    "status": "failed",
                    "report": "Historical Purchasing",
                    "error": "The reporting request failed. Check Function App logs for details."
                }),
                mimetype="application/json",
                status_code=500
            )
        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()

    # Sales-by-item reporting is based on validated invoice line detail.
    # Invoice/CreditMemo/DebitMemo line quantities and extended amounts are
    # signed in the source, so net values are direct sums.
    sales_item_groups = (domain == "sales" and group_by in (
        "item", "item_month", "item_year", "item_compare", "item_change"
    ))
    if sales_item_groups:
        item_number = request_data.get("item_number")
        if item_number is not None:
            item_number = str(item_number).strip()
            if not item_number or len(item_number) > 50:
                return func.HttpResponse(
                    json.dumps({"error": "item_number must be a non-empty value of 50 characters or fewer."}),
                    mimetype="application/json", status_code=400
                )

        try:
            top = int(request_data.get("top", 20))
        except (TypeError, ValueError):
            return func.HttpResponse(
                json.dumps({"error": "top must be an integer between 1 and 100."}),
                mimetype="application/json", status_code=400
            )
        if not 1 <= top <= 100:
            return func.HttpResponse(
                json.dumps({"error": "top must be an integer between 1 and 100."}),
                mimetype="application/json", status_code=400
            )

        ranking_metric = str(request_data.get("ranking", "sales")).strip().lower()
        if ranking_metric not in ("sales", "quantity"):
            return func.HttpResponse(
                json.dumps({"error": "ranking must be 'sales' or 'quantity'."}),
                mimetype="application/json", status_code=400
            )

        sales_item_cte = """
            WITH ItemTransactions AS
            (
                SELECT
                    h.InvDate AS TransactionDate,
                    h.ArtType AS TransactionType,
                    LTRIM(RTRIM(h.InvNum)) AS InvNum,
                    LTRIM(RTRIM(ii.item)) AS ItemNumber,
                    COALESCE(NULLIF(LTRIM(RTRIM(it.description)), ''), 'Unknown item') AS ItemDescription,
                    LTRIM(RTRIM(h.CustNum)) AS CustomerNumber,
                    ISNULL(ii.qty_invoiced, 0) AS Quantity,
                    ISNULL(ii.qty_invoiced, 0) * ISNULL(ii.price, 0) AS ExtendedSales
                FROM dbo.inv_item ii
                INNER JOIN dbo.ESBInvoiceHeaderView h
                    ON h.InvNum = ii.inv_num AND h.InvSeq = ii.inv_seq
                LEFT JOIN dbo.item it ON it.item = ii.item
                WHERE h.InvDate >= %(start_date)s
                  AND h.InvDate < DATEADD(day, 1, %(end_date)s)
                  AND h.ArtType IN ('Invoice', 'CreditMemo', 'DebitMemo')
                  AND (%(item_number)s IS NULL OR LTRIM(RTRIM(ii.item)) = %(item_number)s)
                  AND (%(customer_number)s IS NULL OR LTRIM(RTRIM(h.CustNum)) = %(customer_number)s)
            )
        """

        # Comparison reports span the two requested calendar years. For other
        # item groupings, use the explicit inclusive start/end date filters.
        sales_item_params = {
            "start_date": start_date, "end_date": end_date,
            "item_number": item_number, "customer_number": customer_number,
            "top": top, "base_year": base_year if group_by in ("item_compare", "item_change") else None,
            "comparison_year": comparison_year if group_by in ("item_compare", "item_change") else None
        }

        metric_expression = "NetSales" if ranking_metric == "sales" else "NetQuantity"
        if group_by == "item":
            sales_item_query = sales_item_cte + f"""
                SELECT TOP ({top}) ItemNumber, ItemDescription,
                    SUM(CASE WHEN TransactionType = 'Invoice' THEN Quantity ELSE 0 END) AS InvoiceQuantity,
                    SUM(CASE WHEN TransactionType = 'CreditMemo' THEN Quantity ELSE 0 END) AS CreditQuantity,
                    SUM(CASE WHEN TransactionType = 'DebitMemo' THEN Quantity ELSE 0 END) AS DebitQuantity,
                    SUM(Quantity) AS NetQuantity,
                    SUM(CASE WHEN TransactionType = 'Invoice' THEN ExtendedSales ELSE 0 END) AS InvoiceSales,
                    SUM(CASE WHEN TransactionType = 'CreditMemo' THEN ExtendedSales ELSE 0 END) AS CreditSales,
                    SUM(CASE WHEN TransactionType = 'DebitMemo' THEN ExtendedSales ELSE 0 END) AS DebitSales,
                    SUM(ExtendedSales) AS NetSales,
                    COUNT(DISTINCT InvNum) AS InvoiceCount,
                    COUNT(DISTINCT CustomerNumber) AS CustomerCount
                FROM ItemTransactions
                GROUP BY ItemNumber, ItemDescription
                ORDER BY {metric_expression} DESC, ItemNumber
            """
        elif group_by in ("item_month", "item_year"):
            time_expression = (
                "CONVERT(char(7), TransactionDate, 126)" if group_by == "item_month"
                else "YEAR(TransactionDate)"
            )
            time_alias = "SalesMonth" if group_by == "item_month" else "SalesYear"
            sales_item_query = sales_item_cte + f"""
                SELECT ItemNumber, ItemDescription, {time_expression} AS {time_alias},
                    SUM(CASE WHEN TransactionType = 'Invoice' THEN Quantity ELSE 0 END) AS InvoiceQuantity,
                    SUM(CASE WHEN TransactionType = 'CreditMemo' THEN Quantity ELSE 0 END) AS CreditQuantity,
                    SUM(CASE WHEN TransactionType = 'DebitMemo' THEN Quantity ELSE 0 END) AS DebitQuantity,
                    SUM(Quantity) AS NetQuantity,
                    SUM(CASE WHEN TransactionType = 'Invoice' THEN ExtendedSales ELSE 0 END) AS InvoiceSales,
                    SUM(CASE WHEN TransactionType = 'CreditMemo' THEN ExtendedSales ELSE 0 END) AS CreditSales,
                    SUM(CASE WHEN TransactionType = 'DebitMemo' THEN ExtendedSales ELSE 0 END) AS DebitSales,
                    SUM(ExtendedSales) AS NetSales,
                    COUNT(DISTINCT InvNum) AS InvoiceCount,
                    COUNT(DISTINCT CustomerNumber) AS CustomerCount
                FROM ItemTransactions
                GROUP BY ItemNumber, ItemDescription, {time_expression}
                ORDER BY {time_alias}, {metric_expression} DESC, ItemNumber
            """
        elif group_by == "item_compare":
            sales_item_query = sales_item_cte + """
                SELECT ItemNumber, ItemDescription,
                    SUM(CASE WHEN YEAR(TransactionDate) = %(base_year)s THEN Quantity ELSE 0 END) AS BaseYearQuantity,
                    SUM(CASE WHEN YEAR(TransactionDate) = %(comparison_year)s THEN Quantity ELSE 0 END) AS ComparisonYearQuantity,
                    SUM(CASE WHEN YEAR(TransactionDate) = %(base_year)s THEN ExtendedSales ELSE 0 END) AS BaseYearSales,
                    SUM(CASE WHEN YEAR(TransactionDate) = %(comparison_year)s THEN ExtendedSales ELSE 0 END) AS ComparisonYearSales,
                    SUM(CASE WHEN YEAR(TransactionDate) = %(comparison_year)s THEN Quantity ELSE 0 END) -
                    SUM(CASE WHEN YEAR(TransactionDate) = %(base_year)s THEN Quantity ELSE 0 END) AS QuantityChange,
                    SUM(CASE WHEN YEAR(TransactionDate) = %(comparison_year)s THEN ExtendedSales ELSE 0 END) -
                    SUM(CASE WHEN YEAR(TransactionDate) = %(base_year)s THEN ExtendedSales ELSE 0 END) AS SalesChange
                FROM ItemTransactions
                GROUP BY ItemNumber, ItemDescription
                ORDER BY ItemNumber
            """
        else:  # item_change, ranked independently for increases and decreases
            sales_item_query = sales_item_cte + f"""
                , ItemTotals AS
                (
                    SELECT ItemNumber, ItemDescription,
                        SUM(CASE WHEN YEAR(TransactionDate) = %(base_year)s THEN Quantity ELSE 0 END) AS BaseYearQuantity,
                        SUM(CASE WHEN YEAR(TransactionDate) = %(comparison_year)s THEN Quantity ELSE 0 END) AS ComparisonYearQuantity,
                        SUM(CASE WHEN YEAR(TransactionDate) = %(base_year)s THEN ExtendedSales ELSE 0 END) AS BaseYearSales,
                        SUM(CASE WHEN YEAR(TransactionDate) = %(comparison_year)s THEN ExtendedSales ELSE 0 END) AS ComparisonYearSales
                    FROM ItemTransactions GROUP BY ItemNumber, ItemDescription
                ), Changes AS
                (
                    SELECT *, ComparisonYearQuantity - BaseYearQuantity AS QuantityChange,
                        ComparisonYearSales - BaseYearSales AS SalesChange,
                        CASE WHEN BaseYearQuantity = 0 THEN NULL ELSE (ComparisonYearQuantity - BaseYearQuantity) * 100.0 / BaseYearQuantity END AS QuantityPercentChange,
                        CASE WHEN BaseYearSales = 0 THEN NULL ELSE (ComparisonYearSales - BaseYearSales) * 100.0 / BaseYearSales END AS SalesPercentChange
                    FROM ItemTotals
                ), Ranked AS
                (
                    SELECT *, CASE WHEN {metric_expression.replace('NetSales','SalesChange').replace('NetQuantity','QuantityChange')} >= 0 THEN 'Increase' ELSE 'Decrease' END AS ChangeType,
                        ROW_NUMBER() OVER (PARTITION BY CASE WHEN {metric_expression.replace('NetSales','SalesChange').replace('NetQuantity','QuantityChange')} >= 0 THEN 'Increase' ELSE 'Decrease' END
                            ORDER BY CASE WHEN {metric_expression.replace('NetSales','SalesChange').replace('NetQuantity','QuantityChange')} >= 0 THEN {metric_expression.replace('NetSales','SalesChange').replace('NetQuantity','QuantityChange')} END DESC,
                                     CASE WHEN {metric_expression.replace('NetSales','SalesChange').replace('NetQuantity','QuantityChange')} < 0 THEN {metric_expression.replace('NetSales','SalesChange').replace('NetQuantity','QuantityChange')} END ASC) AS ChangeRank
                    FROM Changes
                )
                SELECT ChangeType, ChangeRank, ItemNumber, ItemDescription, BaseYearQuantity, ComparisonYearQuantity, QuantityChange, QuantityPercentChange, BaseYearSales, ComparisonYearSales, SalesChange, SalesPercentChange
                FROM Ranked WHERE ChangeRank <= %(top)s ORDER BY ChangeType, ChangeRank
            """

        server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
        database = "HARLAN_APP_0709"
        conn = None
        cursor = None
        try:
            connection_string = (
                f"Server={server},1433;"
                f"Database={database};"
                "Authentication=ActiveDirectoryMSI;"
                "Encrypt=yes;"
                "TrustServerCertificate=no;"
            )
            conn = mssql_python.connect(connection_string)
            cursor = conn.cursor()
            cursor.execute(sales_item_query, sales_item_params)
            fetched_rows = cursor.fetchall()

            if group_by == "item":
                columns = ["item", "item_description", "invoice_quantity", "credit_quantity", "debit_quantity", "net_quantity", "invoice_sales", "credit_sales", "debit_sales", "net_sales", "invoice_count", "customer_count"]
            elif group_by in ("item_month", "item_year"):
                time_col = "sales_month" if group_by == "item_month" else "sales_year"
                columns = ["item", "item_description", time_col, "invoice_quantity", "credit_quantity", "debit_quantity", "net_quantity", "invoice_sales", "credit_sales", "debit_sales", "net_sales", "invoice_count", "customer_count"]
            elif group_by == "item_compare":
                columns = ["item", "item_description", "base_year_quantity", "comparison_year_quantity", "base_year_sales", "comparison_year_sales", "quantity_change", "sales_change"]
            else:
                columns = ["change_type", "change_rank", "item", "item_description", "base_year_quantity", "comparison_year_quantity", "quantity_change", "quantity_percent_change", "base_year_sales", "comparison_year_sales", "sales_change", "sales_percent_change"]
            item_rows = [dict(zip(columns, row)) for row in fetched_rows]

            result = {
                "status": "success", "report": "Historical Sales by Item", "domain": "sales",
                "data_status": "Historical static snapshot", "historical_cutoff": "2025-12-31",
                "source": ["dbo.inv_item", "dbo.ESBInvoiceHeaderView", "dbo.item"],
                "period": {"start_date": start_date.isoformat(), "end_date": end_date.isoformat()},
                "group_by": group_by,
                "filters": {"item_number": item_number, "customer_number": customer_number, "top": top, "ranking": ranking_metric, "base_year": base_year if group_by in ("item_compare", "item_change") else None, "comparison_year": comparison_year if group_by in ("item_compare", "item_change") else None},
                "definitions": {
                    "quantity": "Invoice, credit memo, and debit memo line quantities; source signs are retained and net quantity is their sum.",
                    "sales": "Item extended sales = qty_invoiced multiplied by price. Credit memo lines are negative and debit memo lines positive; values reconcile to ESBInvoiceHeaderView ExtendedAmount for the validated 2025 transactions.",
                    "invoice_count": "Distinct invoice numbers represented in item detail; header-only invoices without item detail are not attributed to products.",
                    "customer_count": "Distinct customers with item detail in the selected period.",
                    "ranking": "Top N ranked by net sales or net quantity according to the ranking parameter."
                },
                "returned_groups": len(item_rows), "rows": item_rows
            }
            if group_by in ("item_compare", "item_change"):
                result["comparison"] = {"base_year": base_year, "comparison_year": comparison_year, "ranking": ranking_metric}
            return func.HttpResponse(json.dumps(result, default=str, indent=2), mimetype="application/json", status_code=200)
        except Exception:
            logging.exception("Historical ERP sales-by-item report failed.")
            return func.HttpResponse(json.dumps({"status": "failed", "report": "Historical Sales by Item", "error": "The reporting request failed. Check Function App logs for details."}), mimetype="application/json", status_code=500)
        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()

    # These expressions are selected only from the fixed allowlist above.
    dimension_sql = {
        "sales_month": "CONVERT(char(7), TransactionDate, 126)",
        "salesperson": "Salesperson",
        "salesperson_id": "SalespersonID",
        "customer_number": "CustomerNumber",
        "customer_name": "CustomerName"
    }
    selected_dimensions = allowed_groupings[group_by]
    select_dimensions = [
        f"{dimension_sql[name]} AS {name}"
        for name in selected_dimensions
    ]
    group_expressions = [dimension_sql[name] for name in selected_dimensions]
    dimension_select_sql = (
        ",\n                ".join(select_dimensions) + ","
        if select_dimensions else ""
    )
    group_by_sql = (
        "GROUP BY " + ", ".join(group_expressions)
        if group_expressions else ""
    )
    order_by_sql = (
        "ORDER BY " + ", ".join(
            f"{dimension_sql[name]}" for name in selected_dimensions
        )
        if selected_dimensions else ""
    )

    query = f"""
        WITH PrimaryCustomers AS
        (
            SELECT
                LTRIM(RTRIM(CustNum)) AS CustomerNumber,
                Name AS CustomerName
            FROM dbo.ESBCustomerView
            WHERE CustSeq = 0
        ),
        InvoiceHeaders AS
        (
            SELECT
                LTRIM(RTRIM(CustNum)) AS CustNum,
                LTRIM(RTRIM(InvNum)) AS InvNum,
                InvSeq,
                SalesPersonSlsMan,
                SalesPersonName
            FROM dbo.ESBInvoiceHeaderView
        ),
        Transactions AS
        (
            SELECT
                a.type AS TransactionType,
                a.inv_date AS TransactionDate,
                LTRIM(RTRIM(a.cust_num)) AS CustomerNumber,
                COALESCE(
                    NULLIF(LTRIM(RTRIM(customers.CustomerName)), ''),
                    'Unknown customer'
                ) AS CustomerName,
                CASE
                    WHEN NULLIF(LTRIM(RTRIM(
                        CASE WHEN a.type = 'I'
                             THEN own.SalesPersonSlsMan
                             ELSE original.SalesPersonSlsMan
                        END
                    )), '') IS NULL
                    OR LTRIM(RTRIM(
                        CASE WHEN a.type = 'I'
                             THEN own.SalesPersonSlsMan
                             ELSE original.SalesPersonSlsMan
                        END
                    )) = '0'
                    THEN 'Unassigned'
                    ELSE COALESCE(
                        NULLIF(LTRIM(RTRIM(
                            CASE WHEN a.type = 'I'
                                 THEN own.SalesPersonName
                                 ELSE original.SalesPersonName
                            END
                        )), ''),
                        'Unassigned'
                    )
                END AS Salesperson,
                CASE
                    WHEN NULLIF(LTRIM(RTRIM(
                        CASE WHEN a.type = 'I'
                             THEN own.SalesPersonSlsMan
                             ELSE original.SalesPersonSlsMan
                        END
                    )), '') IS NULL
                    OR LTRIM(RTRIM(
                        CASE WHEN a.type = 'I'
                             THEN own.SalesPersonSlsMan
                             ELSE original.SalesPersonSlsMan
                        END
                    )) = '0'
                    THEN 'Unassigned'
                    ELSE LTRIM(RTRIM(
                        CASE WHEN a.type = 'I'
                             THEN own.SalesPersonSlsMan
                             ELSE original.SalesPersonSlsMan
                        END
                    ))
                END AS SalespersonID,
                a.amount
                    + ISNULL(a.misc_charges, 0)
                    + ISNULL(a.sales_tax, 0)
                    + ISNULL(a.sales_tax_2, 0)
                    + ISNULL(a.freight, 0) AS TransactionAmount
            FROM dbo.artran a
            LEFT JOIN PrimaryCustomers customers
                ON customers.CustomerNumber = LTRIM(RTRIM(a.cust_num))
            LEFT JOIN InvoiceHeaders own
                ON own.CustNum = LTRIM(RTRIM(a.cust_num))
               AND own.InvNum = LTRIM(RTRIM(a.inv_num))
               AND own.InvSeq = a.inv_seq
            LEFT JOIN InvoiceHeaders original
                ON original.CustNum = LTRIM(RTRIM(a.cust_num))
               AND original.InvNum =
                    CASE
                        WHEN NULLIF(LTRIM(RTRIM(a.apply_to_inv_num)), '') IS NOT NULL
                         AND LTRIM(RTRIM(a.apply_to_inv_num)) <> '0'
                        THEN LTRIM(RTRIM(a.apply_to_inv_num))
                        ELSE NULL
                    END
            WHERE a.inv_date >= %(start_date)s
              AND a.inv_date < DATEADD(day, 1, %(end_date)s)
              AND a.type IN ('I', 'C', 'D')
        ),
        FilteredTransactions AS
        (
            SELECT *
            FROM Transactions
            WHERE (%(salesperson_id)s IS NULL OR SalespersonID = %(salesperson_id)s)
              AND (%(customer_number)s IS NULL OR CustomerNumber = %(customer_number)s)
        )
        SELECT
                {dimension_select_sql}
                COUNT_BIG(*) AS TransactionCount,
                SUM(CASE WHEN TransactionType = 'I'
                         THEN TransactionAmount ELSE 0 END) AS GrossInvoiceBillings,
                SUM(CASE WHEN TransactionType = 'C'
                         THEN TransactionAmount ELSE 0 END) AS CreditMemos,
                SUM(CASE WHEN TransactionType = 'D'
                         THEN TransactionAmount ELSE 0 END) AS DebitMemos,
                SUM(CASE WHEN TransactionType = 'I' THEN TransactionAmount
                         WHEN TransactionType = 'C' THEN -TransactionAmount
                         WHEN TransactionType = 'D' THEN TransactionAmount
                         ELSE 0 END) AS PreliminaryNetBillings
        FROM FilteredTransactions
        {group_by_sql}
        {order_by_sql}
    """

    server = "sytelinedb-man-intance.054b4836a25e.database.windows.net"
    database = "HARLAN_APP_0709"
    conn = None
    cursor = None

    try:
        connection_string = (
            f"Server={server},1433;"
            f"Database={database};"
            "Authentication=ActiveDirectoryMSI;"
            "Encrypt=yes;"
            "TrustServerCertificate=no;"
        )
        conn = mssql_python.connect(connection_string)
        cursor = conn.cursor()
        cursor.execute(query, {
            "start_date": start_date,
            "end_date": end_date,
            "salesperson_id": salesperson_id,
            "customer_number": customer_number
        })
        fetched_rows = cursor.fetchall()

        result_rows = []
        for row in fetched_rows:
            output_row = {}
            index = 0
            for dimension in selected_dimensions:
                output_row[dimension] = row[index]
                index += 1
            output_row.update({
                "transaction_count": int(row[index] or 0),
                "gross_invoice_billings": row[index + 1] or 0,
                "credit_memos": row[index + 2] or 0,
                "debit_memos": row[index + 3] or 0,
                "preliminary_net_billings": row[index + 4] or 0
            })
            result_rows.append(output_row)

        totals = {
            "transaction_count": sum(r["transaction_count"] for r in result_rows),
            "gross_invoice_billings": sum((r["gross_invoice_billings"] for r in result_rows), 0),
            "credit_memos": sum((r["credit_memos"] for r in result_rows), 0),
            "debit_memos": sum((r["debit_memos"] for r in result_rows), 0),
            "preliminary_net_billings": sum((r["preliminary_net_billings"] for r in result_rows), 0)
        }

        result = {
            "status": "success",
            "report": "Historical Sales",
            "domain": "sales",
            "data_status": "Historical static snapshot",
            "historical_cutoff": "2025-12-31",
            "source": ["dbo.artran", "dbo.ESBInvoiceHeaderView", "dbo.ESBCustomerView"],
            "period": {
                "start_date": start_date.isoformat(),
                "end_date": end_date.isoformat()
            },
            "group_by": group_by,
            "filters": {
                "salesperson_id": salesperson_id,
                "customer_number": customer_number
            },
            "definitions": {
                "gross_invoice_billings": "Invoice transaction amount plus miscellaneous charges, sales taxes, and freight.",
                "credit_memos": "Credit transaction amount plus miscellaneous charges, sales taxes, and freight.",
                "debit_memos": "Debit transaction amount plus miscellaneous charges, sales taxes, and freight.",
                "preliminary_net_billings": "Gross invoice billings minus credit memos plus debit memos; not represented as GAAP revenue."
            },
            "returned_groups": len(result_rows),
            "totals": totals,
            "rows": result_rows
        }
        return func.HttpResponse(
            json.dumps(result, default=str, indent=2),
            mimetype="application/json",
            status_code=200
        )

    except Exception:
        logging.exception("Historical ERP reporting request failed.")
        return func.HttpResponse(
            json.dumps({
                "status": "failed",
                "report": "Historical Sales",
                "error": "The reporting request failed. Check Function App logs for details."
            }),
            mimetype="application/json",
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()
