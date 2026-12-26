from flask import Flask, render_template, request, redirect, url_for, session, flash
import os
import sqlite3
import re
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
secret_key = os.environ.get("SECRET_KEY")
if os.environ.get("APP_ENV", "").lower() == "production" and not secret_key:
    raise RuntimeError("SECRET_KEY must be set in production.")
app.secret_key = secret_key or "local-development-only-secret-key"

DATABASE = os.environ.get(
    "DATABASE_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "helping_hands.db")
)


# DATABASE CONNECTION
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# DATABASE INITIALIZATION
def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            phone TEXT,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)

    # Add account_status without deleting existing users
    user_columns = [
        row["name"]
        for row in conn.execute("PRAGMA table_info(users)").fetchall()
    ]

    if "account_status" not in user_columns:
        conn.execute("""
            ALTER TABLE users
            ADD COLUMN account_status TEXT NOT NULL DEFAULT 'Active'
        """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS donations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            category TEXT NOT NULL,
            description TEXT NOT NULL,
            quantity TEXT NOT NULL,
            location TEXT NOT NULL,
            status TEXT DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            donation_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            message TEXT,
            status TEXT DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (donation_id) REFERENCES donations(id),
            FOREIGN KEY (receiver_id) REFERENCES users(id)
        )
    """)

    request_columns = [
        row["name"]
        for row in conn.execute("PRAGMA table_info(requests)").fetchall()
    ]

    if "delivery_status" not in request_columns:
        conn.execute("""
            ALTER TABLE requests
            ADD COLUMN delivery_status TEXT DEFAULT 'Not Started'
        """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS centres (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            centre_name TEXT NOT NULL,
            address TEXT NOT NULL,
            contact_person TEXT NOT NULL,
            phone TEXT NOT NULL,
            created_by INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (created_by) REFERENCES users(id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS offline_beneficiaries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            address TEXT NOT NULL,
            phone TEXT NOT NULL,
            item_needed TEXT NOT NULL,
            quantity TEXT NOT NULL,
            centre_id INTEGER,
            status TEXT DEFAULT 'Pending',
            registered_by INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (centre_id) REFERENCES centres(id),
            FOREIGN KEY (registered_by) REFERENCES users(id)
        )
    """)

    beneficiary_columns = [
        row["name"]
        for row in conn.execute(
            "PRAGMA table_info(offline_beneficiaries)"
        ).fetchall()
    ]

    if "donation_id" not in beneficiary_columns:
        conn.execute("""
            ALTER TABLE offline_beneficiaries
            ADD COLUMN donation_id INTEGER
        """)

    if "allocated_quantity" not in beneficiary_columns:
        conn.execute("""
            ALTER TABLE offline_beneficiaries
            ADD COLUMN allocated_quantity TEXT
        """)

    conn.commit()
    conn.close()


init_db()


# LOGIN REQUIRED
def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.", "error")
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


# ROLE REQUIRED
def role_required(role):
    def decorator(function):
        @wraps(function)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                flash("Please login first.", "error")
                return redirect(url_for("login"))

            if session.get("role") != role:
                flash("You are not authorized to access this page.", "error")
                return redirect(url_for("dashboard"))

            return function(*args, **kwargs)
        return wrapper
    return decorator


# HOME
@app.route("/")
def home():
    return render_template("index.html")


# LANGUAGE
@app.route("/set-language/<language>")
def set_language(language):
    session["language"] = language
    return redirect(request.referrer or url_for("home"))


# REGISTER
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "").strip().lower()

        if not all([name, email, password, role]):
            flash("Please fill all required fields.", "error")
            return redirect(url_for("register"))

        if role not in ["donor", "receiver", "volunteer"]:
            flash("Invalid role selected.", "error")
            return redirect(url_for("register"))

        hashed_password = generate_password_hash(password)

        conn = get_db()

        try:
            conn.execute("""
                INSERT INTO users
                (name, email, phone, password, role, account_status)
                VALUES (?, ?, ?, ?, ?, 'Active')
            """, (name, email, phone, hashed_password, role))

            conn.commit()
            flash("Registration successful! Please login.", "success")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("Email already registered.", "error")

        finally:
            conn.close()

    return render_template("register.html")


# LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password"], password):

            if user["account_status"] != "Active":
                flash("Your account is inactive. Please contact the administrator.", "error")
                return redirect(url_for("login"))

            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]

            flash("Login successful!", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.", "error")

    return render_template("login.html")


# DASHBOARD
@app.route("/dashboard")
@login_required
def dashboard():
    if session["role"] == "admin":
        return redirect(url_for("admin_dashboard"))

    return render_template(
        "dashboard.html",
        name=session["name"],
        role=session["role"]
    )


# ADMIN DASHBOARD
@app.route("/admin-dashboard")
@role_required("admin")
def admin_dashboard():
    conn = get_db()

    total_users = conn.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]

    total_donations = conn.execute(
        "SELECT COUNT(*) FROM donations"
    ).fetchone()[0]

    total_beneficiaries = conn.execute(
        "SELECT COUNT(*) FROM offline_beneficiaries"
    ).fetchone()[0]

    total_centres = conn.execute(
        "SELECT COUNT(*) FROM centres"
    ).fetchone()[0]

    conn.close()

    return render_template(
        "admin_dashboard.html",
        total_users=total_users,
        total_donations=total_donations,
        total_beneficiaries=total_beneficiaries,
        total_centres=total_centres,
        name=session["name"]
    )


# ADMIN: VIEW USERS
@app.route("/admin-users")
@role_required("admin")
def admin_users():
    conn = get_db()

    users = conn.execute("""
        SELECT id, name, email, phone, role, account_status
        FROM users
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template("admin_users.html", users=users)


# ADMIN: ACTIVATE / DEACTIVATE USERS
@app.route("/admin-user-status/<int:user_id>/<status>", methods=["POST"])
@role_required("admin")
def admin_user_status(user_id, status):
    if status not in ["Active", "Inactive"]:
        flash("Invalid account status.", "error")
        return redirect(url_for("admin_users"))

    if user_id == session["user_id"]:
        flash("You cannot deactivate your own account.", "error")
        return redirect(url_for("admin_users"))

    conn = get_db()

    target_user = conn.execute(
        "SELECT id, role FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()

    if not target_user:
        conn.close()
        flash("User not found.", "error")
        return redirect(url_for("admin_users"))

    if target_user["role"] == "admin":
        conn.close()
        flash("Admin accounts cannot be deactivated here.", "error")
        return redirect(url_for("admin_users"))

    conn.execute("""
        UPDATE users
        SET account_status = ?
        WHERE id = ?
    """, (status, user_id))

    conn.commit()
    conn.close()

    flash("User account status updated successfully.", "success")
    return redirect(url_for("admin_users"))

    # ADMIN: DELETE USER
@app.route("/admin-delete-user/<int:user_id>", methods=["POST"])
@role_required("admin")
def admin_delete_user(user_id):

    if user_id == session["user_id"]:
        flash("You cannot delete your own admin account.", "error")
        return redirect(url_for("admin_users"))

    conn = get_db()

    user = conn.execute(
        "SELECT id, role FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()

    if not user:
        conn.close()
        flash("User not found.", "error")
        return redirect(url_for("admin_users"))

    if user["role"] == "admin":
        conn.close()
        flash("Admin accounts cannot be deleted.", "error")
        return redirect(url_for("admin_users"))

    related_records = 0

    if user["role"] == "donor":
        related_records += conn.execute(
            "SELECT COUNT(*) FROM donations WHERE user_id = ?",
            (user_id,)
        ).fetchone()[0]

    if user["role"] == "receiver":
        related_records += conn.execute(
            "SELECT COUNT(*) FROM requests WHERE receiver_id = ?",
            (user_id,)
        ).fetchone()[0]

    if user["role"] == "volunteer":
        related_records += conn.execute(
            "SELECT COUNT(*) FROM centres WHERE created_by = ?",
            (user_id,)
        ).fetchone()[0]

        related_records += conn.execute(
            "SELECT COUNT(*) FROM offline_beneficiaries WHERE registered_by = ?",
            (user_id,)
        ).fetchone()[0]

    if related_records > 0:
        conn.close()
        flash(
            "This user has existing project records and cannot be deleted. You can deactivate the account instead.",
            "error"
        )
        return redirect(url_for("admin_users"))

    conn.execute(
        "DELETE FROM users WHERE id = ?",
        (user_id,)
    )

    conn.commit()
    conn.close()

    flash("User deleted successfully!", "success")
    return redirect(url_for("admin_users"))


# ADMIN: VIEW DONATIONS
@app.route("/admin-donations")
@role_required("admin")
def admin_donations():
    conn = get_db()

    donations = conn.execute("""
        SELECT donations.*, users.name AS donor_name
        FROM donations
        LEFT JOIN users ON donations.user_id = users.id
        ORDER BY donations.id DESC
    """).fetchall()

    conn.close()

    return render_template("admin_donations.html", donations=donations)


# ADMIN: VIEW REQUESTS
@app.route("/admin-requests")
@role_required("admin")
def admin_requests():
    conn = get_db()

    requests_list = conn.execute("""
        SELECT
            requests.*,
            receiver.name AS receiver_name,
            donor.name AS donor_name,
            donations.category,
            donations.description,
            donations.quantity
        FROM requests
        LEFT JOIN users AS receiver
            ON requests.receiver_id = receiver.id
        LEFT JOIN donations
            ON requests.donation_id = donations.id
        LEFT JOIN users AS donor
            ON donations.user_id = donor.id
        ORDER BY requests.id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "admin_requests.html",
        requests=requests_list
    )


# DONOR: ADD DONATION
@app.route("/add-donation", methods=["GET", "POST"])
@role_required("donor")
def add_donation():
    if request.method == "POST":
        category = request.form.get("category", "").strip()
        description = request.form.get("description", "").strip()
        quantity = request.form.get("quantity", "").strip()
        location = request.form.get("location", "").strip()

        if not all([category, description, quantity, location]):
            flash("Please fill all fields.", "error")
            return redirect(url_for("add_donation"))

        conn = get_db()

        conn.execute("""
            INSERT INTO donations
            (user_id, category, description, quantity, location, status)
            VALUES (?, ?, ?, ?, ?, 'Pending')
        """, (
            session["user_id"],
            category,
            description,
            quantity,
            location
        ))

        conn.commit()
        conn.close()

        flash("Donation added successfully!", "success")
        return redirect(url_for("my_donations"))

    return render_template("donation.html")


# DONOR: MY DONATIONS
@app.route("/my-donations")
@role_required("donor")
def my_donations():
    conn = get_db()

    donations = conn.execute("""
        SELECT * FROM donations
        WHERE user_id = ?
        ORDER BY id DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template("my_donations.html", donations=donations)


# RECEIVER: AVAILABLE DONATIONS
@app.route("/available-donations")
@role_required("receiver")
def available_donations():
    conn = get_db()

    donations = conn.execute("""
        SELECT donations.*, users.name AS donor_name
        FROM donations
        JOIN users ON donations.user_id = users.id
        WHERE donations.status IN ('Pending', 'Available')
        ORDER BY donations.id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "available_donations.html",
        donations=donations
    )


# DONOR: EDIT DONATION
@app.route("/edit-donation/<int:donation_id>", methods=["GET", "POST"])
@role_required("donor")
def edit_donation(donation_id):
    conn = get_db()

    donation = conn.execute("""
        SELECT * FROM donations
        WHERE id = ? AND user_id = ?
    """, (donation_id, session["user_id"])).fetchone()

    if not donation:
        conn.close()
        flash("Donation not found.", "error")
        return redirect(url_for("my_donations"))

    if request.method == "POST":
        category = request.form.get("category", "").strip()
        description = request.form.get("description", "").strip()
        quantity = request.form.get("quantity", "").strip()
        location = request.form.get("location", "").strip()

        if not all([category, description, quantity, location]):
            conn.close()
            flash("Please fill all fields.", "error")
            return redirect(url_for("edit_donation", donation_id=donation_id))

        conn.execute("""
            UPDATE donations
            SET category = ?, description = ?, quantity = ?, location = ?
            WHERE id = ? AND user_id = ?
        """, (
            category,
            description,
            quantity,
            location,
            donation_id,
            session["user_id"]
        ))

        conn.commit()
        conn.close()

        flash("Donation updated successfully!", "success")
        return redirect(url_for("my_donations"))

    conn.close()

    return render_template(
        "edit_donation.html",
        donation=donation
    )


# DONOR: DELETE DONATION
@app.route("/delete-donation/<int:donation_id>", methods=["POST"])
@role_required("donor")
def delete_donation(donation_id):
    conn = get_db()

    existing = conn.execute("""
        SELECT id FROM donations
        WHERE id = ? AND user_id = ?
    """, (donation_id, session["user_id"])).fetchone()

    if not existing:
        conn.close()
        flash("Donation not found.", "error")
        return redirect(url_for("my_donations"))

    linked_request = conn.execute("""
        SELECT id FROM requests WHERE donation_id = ?
    """, (donation_id,)).fetchone()

    if linked_request:
        conn.close()
        flash("This donation has requests and cannot be deleted.", "error")
        return redirect(url_for("my_donations"))

    conn.execute("""
        DELETE FROM donations
        WHERE id = ? AND user_id = ?
    """, (donation_id, session["user_id"]))

    conn.commit()
    conn.close()

    flash("Donation deleted successfully!", "success")
    return redirect(url_for("my_donations"))


# RECEIVER: REQUEST DONATION
@app.route("/request-item/<int:donation_id>", methods=["GET", "POST"])
@role_required("receiver")
def request_item(donation_id):
    conn = get_db()

    donation = conn.execute("""
        SELECT * FROM donations WHERE id = ?
    """, (donation_id,)).fetchone()

    if not donation:
        conn.close()
        flash("Donation not found.", "error")
        return redirect(url_for("available_donations"))

    if request.method == "POST":
        message = request.form.get("message", "").strip()

        existing = conn.execute("""
            SELECT id FROM requests
            WHERE donation_id = ? AND receiver_id = ?
        """, (donation_id, session["user_id"])).fetchone()

        if existing:
            conn.close()
            flash("You have already requested this donation.", "error")
            return redirect(url_for("my_requests"))

        conn.execute("""
            INSERT INTO requests
            (donation_id, receiver_id, message, status, delivery_status)
            VALUES (?, ?, ?, 'Pending', 'Not Started')
        """, (donation_id, session["user_id"], message))

        conn.commit()
        conn.close()

        flash("Donation request sent successfully!", "success")
        return redirect(url_for("my_requests"))

    conn.close()

    return render_template(
        "available_donations.html",
        donations=[donation],
        selected_donation=donation
    )


# RECEIVER: MY REQUESTS
@app.route("/my-requests")
@role_required("receiver")
def my_requests():
    conn = get_db()

    requests_list = conn.execute("""
        SELECT
            requests.*,
            donations.category,
            donations.description,
            donations.quantity,
            donations.location,
            users.name AS donor_name
        FROM requests
        JOIN donations ON requests.donation_id = donations.id
        JOIN users ON donations.user_id = users.id
        WHERE requests.receiver_id = ?
        ORDER BY requests.id DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "my_requests.html",
        requests=requests_list
    )


# DONOR: VIEW REQUESTS
@app.route("/donor-requests")
@role_required("donor")
def donor_requests():
    conn = get_db()

    requests_list = conn.execute("""
        SELECT
            requests.*,
            donations.category,
            donations.description,
            donations.quantity,
            users.name AS receiver_name
        FROM requests
        JOIN donations ON requests.donation_id = donations.id
        JOIN users ON requests.receiver_id = users.id
        WHERE donations.user_id = ?
        ORDER BY requests.id DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "donor_requests.html",
        requests=requests_list
    )


# DONOR: ACCEPT OR REJECT REQUEST
@app.route("/update-request/<int:request_id>/<status>", methods=["POST"])
@role_required("donor")
def update_request(request_id, status):
    if status not in ["Accepted", "Rejected"]:
        flash("Invalid request status.", "error")
        return redirect(url_for("donor_requests"))

    conn = get_db()

    donation_request = conn.execute("""
        SELECT requests.id
        FROM requests
        JOIN donations ON requests.donation_id = donations.id
        WHERE requests.id = ? AND donations.user_id = ?
    """, (request_id, session["user_id"])).fetchone()

    if not donation_request:
        conn.close()
        flash("Request not found.", "error")
        return redirect(url_for("donor_requests"))

    conn.execute("""
        UPDATE requests
        SET status = ?
        WHERE id = ?
    """, (status, request_id))

    conn.commit()
    conn.close()

    flash("Request " + status.lower() + " successfully!", "success")
    return redirect(url_for("donor_requests"))


# VOLUNTEER: VIEW TASKS
@app.route("/volunteer-tasks")
@role_required("volunteer")
def volunteer_tasks():
    conn = get_db()

    tasks = conn.execute("""
        SELECT
            requests.*,
            requests.id AS request_id,
            donations.category,
            donations.description,
            donations.quantity,
            donations.location,
            receiver.name AS receiver_name,
            receiver.phone AS receiver_phone,
            donor.name AS donor_name
        FROM requests
        JOIN donations ON requests.donation_id = donations.id
        JOIN users AS receiver ON requests.receiver_id = receiver.id
        JOIN users AS donor ON donations.user_id = donor.id
        WHERE requests.status = 'Accepted'
        ORDER BY requests.id DESC
    """).fetchall()

    conn.close()

    return render_template("volunteer_tasks.html", tasks=tasks)
# VOLUNTEER: REGISTER CENTRE
@app.route("/register-centre", methods=["GET", "POST"])
@role_required("volunteer")
def register_centre():
    if request.method == "POST":
        centre_name = request.form.get("centre_name", "").strip()
        address = request.form.get("address", "").strip()
        contact_person = request.form.get("contact_person", "").strip()
        phone = request.form.get("phone", "").strip()

        if not all([centre_name, address, contact_person, phone]):
            flash("Please fill all fields.", "error")
            return redirect(url_for("register_centre"))

        conn = get_db()

        conn.execute("""
            INSERT INTO centres
            (centre_name, address, contact_person, phone, created_by)
            VALUES (?, ?, ?, ?, ?)
        """, (
            centre_name,
            address,
            contact_person,
            phone,
            session["user_id"]
        ))

        conn.commit()
        conn.close()

        flash("Donation centre registered successfully!", "success")
        return redirect(url_for("dashboard"))

    return render_template("register_centre.html")


# VOLUNTEER: VIEW CENTRES
@app.route("/registered-centres")
@role_required("volunteer")
def registered_centres():
    conn = get_db()

    centres = conn.execute("""
        SELECT centres.*, users.name AS volunteer_name
        FROM centres
        LEFT JOIN users ON centres.created_by = users.id
        ORDER BY centres.id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "registered_centres.html",
        centres=centres
    )

    # ADMIN: VIEW REGISTERED CENTRES
@app.route("/admin-registered-centres")
@role_required("admin")
def admin_registered_centres():
    conn = get_db()

    centres = conn.execute("""
        SELECT centres.*, users.name AS volunteer_name
        FROM centres
        LEFT JOIN users ON centres.created_by = users.id
        ORDER BY centres.id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "registered_centres.html",
        centres=centres
    )


# VOLUNTEER: REGISTER OFFLINE BENEFICIARY
@app.route("/register-beneficiary", methods=["GET", "POST"])
@role_required("volunteer")
def register_beneficiary():
    conn = get_db()

    centres = conn.execute(
        "SELECT * FROM centres ORDER BY centre_name"
    ).fetchall()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        address = request.form.get("address", "").strip()
        phone = request.form.get("phone", "").strip()
        item_needed = request.form.get("item_needed", "").strip()
        quantity = request.form.get("quantity", "").strip()
        centre_id = request.form.get("centre_id") or None

        if not all([name, address, phone, item_needed, quantity]):
            conn.close()
            flash("Please fill all required fields.", "error")
            return redirect(url_for("register_beneficiary"))

        conn.execute("""
            INSERT INTO offline_beneficiaries
            (name, address, phone, item_needed, quantity,
             centre_id, registered_by, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'Pending')
        """, (
            name,
            address,
            phone,
            item_needed,
            quantity,
            centre_id,
            session["user_id"]
        ))

        conn.commit()
        conn.close()

        flash("Offline beneficiary registered successfully!", "success")
        return redirect(url_for("dashboard"))

    conn.close()

    return render_template(
        "register_beneficiary.html",
        centres=centres
    )


# VOLUNTEER: VIEW OFFLINE BENEFICIARIES
@app.route("/offline-beneficiaries")
@role_required("volunteer")
def offline_beneficiaries():
    conn = get_db()

    beneficiaries = conn.execute("""
        SELECT
            offline_beneficiaries.*,
            centres.centre_name
        FROM offline_beneficiaries
        LEFT JOIN centres
            ON offline_beneficiaries.centre_id = centres.id
        ORDER BY offline_beneficiaries.id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "offline_beneficiaries.html",
        beneficiaries=beneficiaries
    )

    return render_template(
    "offline_beneficiaries.html",
    beneficiaries=beneficiaries
)

# ADMIN: VIEW OFFLINE BENEFICIARIES
@app.route("/admin-offline-beneficiaries")
@role_required("admin")
def admin_offline_beneficiaries():
    conn = get_db()

    beneficiaries = conn.execute("""
        SELECT
            offline_beneficiaries.*,
            centres.centre_name
        FROM offline_beneficiaries
        LEFT JOIN centres
            ON offline_beneficiaries.centre_id = centres.id
        ORDER BY offline_beneficiaries.id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "offline_beneficiaries.html",
        beneficiaries=beneficiaries
    )


# QUANTITY HELPER
def parse_quantity(value):
    match = re.search(r"(\d+(?:\.\d+)?)\s*([a-zA-Z]+)", value)

    if not match:
        raise ValueError("Enter quantity with a number and unit, such as 5 kg.")

    number = float(match.group(1))
    unit = match.group(2).lower()

    return number, unit


# VOLUNTEER: ALLOCATE DONATION
@app.route("/allocate-donation/<int:beneficiary_id>", methods=["GET", "POST"])
@role_required("volunteer")
def allocate_donation(beneficiary_id):
    conn = get_db()

    beneficiary = conn.execute("""
        SELECT * FROM offline_beneficiaries
        WHERE id = ?
    """, (beneficiary_id,)).fetchone()

    if not beneficiary:
        conn.close()
        flash("Beneficiary not found.", "error")
        return redirect(url_for("offline_beneficiaries"))

    donations = conn.execute("""
        SELECT donations.*, users.name AS donor_name
        FROM donations
        JOIN users ON donations.user_id = users.id
        WHERE donations.status IN ('Pending', 'Available')
        ORDER BY donations.id DESC
    """).fetchall()

    if request.method == "POST":
        donation_id = request.form.get("donation_id")
        allocated_quantity = request.form.get("allocated_quantity", "").strip()

        if not donation_id or not allocated_quantity:
            conn.close()
            flash("Please select a donation and enter quantity.", "error")
            return redirect(url_for("allocate_donation", beneficiary_id=beneficiary_id))

        donation = conn.execute("""
            SELECT * FROM donations WHERE id = ?
        """, (donation_id,)).fetchone()

        if not donation:
            conn.close()
            flash("Donation not found.", "error")
            return redirect(url_for("allocate_donation", beneficiary_id=beneficiary_id))

        try:
            available_number, available_unit = parse_quantity(donation["quantity"])
            allocate_number, allocate_unit = parse_quantity(allocated_quantity)
            needed_number, needed_unit = parse_quantity(beneficiary["quantity"])

            if available_unit != allocate_unit or needed_unit != allocate_unit:
                raise ValueError("Quantity units must match.")

            if donation["category"].lower() != beneficiary["item_needed"].lower():
                raise ValueError("Donation category does not match the beneficiary's need.")

            if allocate_number <= 0 or allocate_number > available_number:
                raise ValueError("Allocated quantity must be greater than zero and not exceed the available quantity.")

            if allocate_number > needed_number:
                raise ValueError("You cannot allocate more than the beneficiary needs.")

        except ValueError as error:
            conn.close()
            flash(str(error), "error")
            return redirect(url_for("allocate_donation", beneficiary_id=beneficiary_id))

        remaining = available_number - allocate_number
        remaining_text = f"{remaining:g} {available_unit}"

        if remaining == 0:
            donation_status = "Allocated"
        else:
            donation_status = "Available"

        conn.execute("""
            UPDATE donations
            SET quantity = ?, status = ?
            WHERE id = ?
        """, (remaining_text, donation_status, donation_id))

        conn.execute("""
            UPDATE offline_beneficiaries
            SET status = 'Allocated',
                donation_id = ?,
                allocated_quantity = ?
            WHERE id = ?
        """, (donation_id, allocated_quantity, beneficiary_id))

        conn.commit()
        conn.close()

        flash("Donation allocated successfully!", "success")
        return redirect(url_for("offline_beneficiaries"))

    conn.close()

    return render_template(
        "allocate_donation.html",
        beneficiary=beneficiary,
        donations=donations
    )


# VOLUNTEER: VIEW AVAILABLE DONATIONS
@app.route("/volunteer-available-donations")
@role_required("volunteer")
def volunteer_available_donations():
    conn = get_db()

    donations = conn.execute("""
        SELECT donations.*, users.name AS donor_name
        FROM donations
        JOIN users ON donations.user_id = users.id
        WHERE donations.status IN ('Pending', 'Available')
        ORDER BY donations.id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "volunteer_available_donations.html",
        donations=donations
    )


# VOLUNTEER: UPDATE DELIVERY STATUS
@app.route(
    "/update-delivery/<int:request_id>/<status>",
    methods=["POST"]
)
@role_required("volunteer")
def update_delivery(request_id, status):
    allowed_statuses = ["Picked Up", "Delivered"]

    if status not in allowed_statuses:
        flash("Invalid delivery status.", "error")
        return redirect(url_for("volunteer_tasks"))

    conn = get_db()

    result = conn.execute("""
        UPDATE requests
        SET delivery_status = ?
        WHERE id = ? AND status = 'Accepted'
    """, (status, request_id))

    conn.commit()
    conn.close()

    if result.rowcount:
        flash("Delivery status updated successfully!", "success")
    else:
        flash("Task not found.", "error")

    return redirect(url_for("volunteer_tasks"))


# LOGOUT
@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("home"))


# RUN APPLICATION
if __name__ == "__main__":
    app.run(debug=True)