import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from config import Config
from database import connect_db, init_db
from modules.audit import log_audit_event
from modules.authentication import hash_password

# dummy demo accounts
SYNTHETIC_USERS = [
    ("admin_minh", "Minh Tran (Store Admin)", "admin@ssguard.local", "admin", "Admin#SSG2026!"),
    ("support_linh", "Linh Nguyen (Support)", "support@ssguard.local", "support", "Support#SSG2026!"),
    ("warehouse_nam", "Nam Pham (Warehouse)", "warehouse@ssguard.local", "warehouse", "Pack#SSG2026!"),
    ("cust_an", "An Le (Customer)", "an.le@example.test", "customer", "ShoeBuyer1!"),
    ("cust_hoa", "Hoa Vo (Customer)", "hoa.vo@example.test", "customer", "ShoeBuyer2!"),
    ("demo_staff", "Khai Do (POS Staff)", "khai.do@ssguard.local", "support", "demo123"),
]

# dummy demo orders
SYNTHETIC_ORDERS = [
    (1001, "SSG-4A91-C208", "cust_an", "An Le", "0901000101", "142 Nguyen Van Linh St, Tan Phong Ward", "District 7, Ho Chi Minh City", "AeroStride Runner V4 - Cloud White", "EU 42", 2450000, "DISPATCHED", "Call 10 minutes before arrival at lobby.", "2026-12-23T08:15:00Z", "2026-12-24T07:30:00Z"),
    (1002, "SSG-8F12-B741", "cust_hoa", "Hoa Vo", "0902000202", "88 Le Loi Blvd, Ben Nghe Ward", "District 1, Ho Chi Minh City", "UrbanCourt Low Leather - Obsidian", "EU 39", 3190000, "DISPATCHED", "Deliver to reception desk during office hours.", "2026-12-23T09:40:00Z", "2026-12-24T08:05:00Z"),
    (1003, "SSG-1D55-E903", "cust_an", "An Le", "0901000101", "142 Nguyen Van Linh St, Tan Phong Ward", "District 7, Ho Chi Minh City", "TrailPeak GoreGrip - Moss Green", "EU 42", 2890000, "PACKED", "Double-box requested for gift.", "2026-12-23T11:20:00Z", None),
    (1004, "SSG-7C30-A419", "cust_hoa", "Hoa Vo", "0903000303", "27 Phan Xich Long St, Ward 2", "Phu Nhuan District, Ho Chi Minh City", "Velocity Knit Pro - Cobalt Blue", "EU 38", 2150000, "DISPATCHED", "Evening delivery preferred after 18:00.", "2026-12-23T13:05:00Z", "2026-12-24T08:45:00Z"),
    (1005, "SSG-5E84-D112", "cust_an", "Bao Truong", "0904000404", "55 Tran Hung Dao St, Hoan Kiem", "Hoan Kiem District, Hanoi", "Heritage Suede 88 - Sand Beige", "EU 43", 3650000, "DISPATCHED", "Fragile shoe box; handle carefully.", "2026-12-23T14:50:00Z", "2026-12-24T09:10:00Z"),
    (1006, "SSG-9B27-F604", "cust_hoa", "Chi Dang", "0905000505", "19 Vo Van Tan St, Ward 6", "District 3, Ho Chi Minh City", "FlexFoam Marathon - Solar Orange", "EU 40", 4200000, "DISPATCHED", "Customer pays COD in cash on inspection.", "2026-12-23T16:10:00Z", "2026-12-24T09:25:00Z"),
    (1007, "SSG-2A63-C885", "cust_an", "Duc Hoang", "0906000606", "310 Bach Dang St, Hai Chau", "Hai Chau District, Da Nang", "StreetLoft High Canvas - Charcoal", "EU 44", 1850000, "DISPATCHED", "Leave with apartment security if absent.", "2026-12-23T17:30:00Z", "2026-12-24T09:40:00Z"),
    (1008, "SSG-6F09-E317", "cust_hoa", "Giang Bui", "0907000707", "74 Nguyen Hue Blvd, Ben Nghe Ward", "District 1, Ho Chi Minh City", "CloudWalk Slip-On - Pearl Grey", "EU 37", 1590000, "PROCESSING", "Standard packaging.", "2026-12-24T06:50:00Z", None),
    (1009, "SSG-3C41-B529", "cust_an", "Hung Ngo", "0908000808", "120 Xa Lo Ha Noi, Thao Dien Ward", "Thu Duc City, Ho Chi Minh City", "AeroStride Runner V4 - Midnight Black", "EU 41", 2450000, "DELIVERED", "Delivered cleanly on first attempt.", "2026-12-21T10:00:00Z", "2026-12-22T08:00:00Z"),
    (1010, "SSG-0E78-A962", "cust_hoa", "Khanh Ly", "0909000909", "45 Cau Giay St, Quan Hoa Ward", "Cau Giay District, Hanoi", "UrbanCourt Low Leather - Ivory Green", "EU 40", 3190000, "DISPATCHED", "Verify EU 40 size label before handoff.", "2026-12-24T07:15:00Z", "2026-12-24T10:05:00Z"),
]


def seed(db_path=Config.DATABASE_PATH):
    path = Path(db_path)
    if path.exists():
        path.unlink()

    init_db(str(path))
    conn = connect_db(str(path))
    try:
        user_ids = {}
        for username, full_name, email, role, plain_pw in SYNTHETIC_USERS:
            cur = conn.execute(
                "INSERT INTO users (username, full_name, email, role, password_hash, vulnerable_password, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (username, full_name, email, role, hash_password(plain_pw), plain_pw, "2026-12-20T00:00:00Z"),
            )
            user_ids[username] = cur.lastrowid

        for oid, tracking_code, owner_uname, cname, phone, street, district, model, size, cod, status, note, created_at, dispatched_at in SYNTHETIC_ORDERS:
            conn.execute(
                "INSERT INTO orders (id, tracking_code, customer_user_id, customer_name, phone, street_address, "
                "district_city, shoe_model, shoe_size, cod_amount, status, delivery_note, created_at, dispatched_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (oid, tracking_code, user_ids[owner_uname], cname, phone, street, district, model, size, cod, status, note, created_at, dispatched_at),
            )
        conn.commit()

        log_audit_event(conn, action="SYSTEM_SEEDED", username="system", role="admin", details="Seeded database.")
        print(f"[OK] Seeded db: {path} ({len(SYNTHETIC_USERS)} users, {len(SYNTHETIC_ORDERS)} orders)")
    finally:
        conn.close()


if __name__ == "__main__":
    seed()
