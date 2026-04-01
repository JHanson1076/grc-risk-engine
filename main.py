from __future__ import annotations

"""
GRC / IAM Risk Engine

This project analyzes user role entitlement data to detect common access risks,
including segregation of duties (SoD) conflicts, dormant accounts, excessive privilege,
and privileged access requiring review.

It also includes a lightweight User Access Review (UAR) workflow that turns findings
into review items with status, due dates, comments, and decision timestamps.

Run locally with:
    python -m uvicorn main:app --reload
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from io import StringIO
from typing import Any, Literal
from uuid import uuid4

import pandas as pd
from fastapi import FastAPI, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

app = FastAPI(title="GRC Risk Engine", version="0.2.0")

UTC = timezone.utc
NOW = datetime.now(UTC)
DORMANT_DAYS = 90
REVIEW_STATUSES = {"PENDING", "APPROVED", "REVOKED", "ESCALATED"}


class Finding(BaseModel):
    finding_id: str
    finding_type: str
    severity: str
    user_id: str
    username: str
    details: str
    framework_mapping: list[str] = Field(default_factory=list)
    recommended_action: str


class Summary(BaseModel):
    total_users: int
    total_findings: int
    findings_by_type: dict[str, int]
    findings_by_severity: dict[str, int]


class AnalysisResponse(BaseModel):
    summary: Summary
    findings: list[Finding]


class ReviewItem(BaseModel):
    review_id: str
    finding_id: str
    user_id: str
    username: str
    manager: str
    finding_type: str
    severity: str
    status: Literal["PENDING", "APPROVED", "REVOKED", "ESCALATED"]
    due_date: str
    comments: str | None = None
    decision_timestamp: str | None = None
    recommended_action: str


class ReviewDecisionRequest(BaseModel):
    status: Literal["APPROVED", "REVOKED", "ESCALATED"]
    comments: str = Field(min_length=1, max_length=500)


class ReviewSummary(BaseModel):
    total_reviews: int
    by_status: dict[str, int]
    overdue_reviews: int


class ReviewListResponse(BaseModel):
    summary: ReviewSummary
    review_items: list[ReviewItem]


@dataclass(frozen=True)
class SodRule:
    rule_id: str
    access_a: str
    access_b: str
    risk_description: str
    severity: str
    framework_mapping: list[str]
    recommended_action: str


SOD_RULES: list[SodRule] = [
    SodRule(
        rule_id="SOD-001",
        access_a="AP_INVOICE_CREATE",
        access_b="PAYMENT_RELEASE",
        risk_description="User can both create invoices and release payments.",
        severity="High",
        framework_mapping=["SOX-ITGC", "NIST PR.AC-4", "SOC2 CC6"],
        recommended_action="Remove one conflicting access path or apply approved mitigating control.",
    ),
    SodRule(
        rule_id="SOD-002",
        access_a="VENDOR_MASTER_MAINTAIN",
        access_b="PAYMENT_RELEASE",
        risk_description="User can maintain vendors and release payments.",
        severity="High",
        framework_mapping=["SOX-ITGC", "NIST PR.AC-4", "SOC2 CC6"],
        recommended_action="Separate vendor maintenance from payment approval responsibilities.",
    ),
    SodRule(
        rule_id="SOD-003",
        access_a="GL_JOURNAL_POST",
        access_b="GL_JOURNAL_APPROVE",
        risk_description="User can both post and approve journal entries.",
        severity="Medium",
        framework_mapping=["SOX-ITGC", "NIST PR.AC-4"],
        recommended_action="Enforce maker-checker review for journal activity.",
    ),
]

PRIVILEGED_ACCESS = {
    "SAP_ALL",
    "FIREFIGHTER",
    "PROD_DB_ADMIN",
    "CYBERARK_VAULT_ADMIN",
    "DOMAIN_ADMIN",
}

HIGH_RISK_ACCESS = {
    "PAYMENT_RELEASE",
    "VENDOR_MASTER_MAINTAIN",
    "GL_JOURNAL_APPROVE",
    "FIREFIGHTER",
    "SAP_ALL",
    "PROD_DB_ADMIN",
    "CYBERARK_VAULT_ADMIN",
}

review_store: dict[str, ReviewItem] = {}


def build_sample_frames() -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    users = pd.DataFrame(
        [
            {
                "user_id": "U001",
                "username": "jsmith",
                "manager": "fin_mgr_1",
                "last_login": (NOW - timedelta(days=12)).isoformat(),
                "account_type": "standard",
                "status": "active",
            },
            {
                "user_id": "U002",
                "username": "adoe",
                "manager": "fin_mgr_2",
                "last_login": (NOW - timedelta(days=130)).isoformat(),
                "account_type": "standard",
                "status": "active",
            },
            {
                "user_id": "U003",
                "username": "svc_pay",
                "manager": "it_ops",
                "last_login": (NOW - timedelta(days=2)).isoformat(),
                "account_type": "service",
                "status": "active",
            },
            {
                "user_id": "U004",
                "username": "khall",
                "manager": "controller",
                "last_login": (NOW - timedelta(days=4)).isoformat(),
                "account_type": "standard",
                "status": "active",
            },
        ]
    )

    user_roles = pd.DataFrame(
        [
            {"user_id": "U001", "role": "AP_CLERK"},
            {"user_id": "U001", "role": "PAYMENT_APPROVER"},
            {"user_id": "U002", "role": "GL_ACCOUNTANT"},
            {"user_id": "U003", "role": "FIREFIGHTER_ROLE"},
            {"user_id": "U004", "role": "VENDOR_ADMIN"},
            {"user_id": "U004", "role": "PAYMENT_APPROVER"},
        ]
    )

    role_access = pd.DataFrame(
        [
            {"role": "AP_CLERK", "access": "AP_INVOICE_CREATE"},
            {"role": "PAYMENT_APPROVER", "access": "PAYMENT_RELEASE"},
            {"role": "GL_ACCOUNTANT", "access": "GL_JOURNAL_POST"},
            {"role": "GL_ACCOUNTANT", "access": "GL_JOURNAL_APPROVE"},
            {"role": "FIREFIGHTER_ROLE", "access": "FIREFIGHTER"},
            {"role": "VENDOR_ADMIN", "access": "VENDOR_MASTER_MAINTAIN"},
        ]
    )

    return users, user_roles, role_access


def ensure_columns(df: pd.DataFrame, required: set[str], name: str) -> None:
    missing = required - set(df.columns)
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"{name} missing required columns: {sorted(missing)}",
        )


async def read_csv_upload(upload: UploadFile) -> pd.DataFrame:
    raw = await upload.read()
    if not raw:
        raise HTTPException(status_code=400, detail=f"{upload.filename} is empty.")
    try:
        text = raw.decode("utf-8-sig")
        return pd.read_csv(StringIO(text))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse CSV {upload.filename}: {exc}")


def merge_user_access(
    users: pd.DataFrame,
    user_roles: pd.DataFrame,
    role_access: pd.DataFrame,
) -> pd.DataFrame:
    ensure_columns(users, {"user_id", "username", "manager", "last_login", "account_type", "status"}, "users")
    ensure_columns(user_roles, {"user_id", "role"}, "user_roles")
    ensure_columns(role_access, {"role", "access"}, "role_access")

    merged = user_roles.merge(role_access, on="role", how="left")
    merged = users.merge(merged, on="user_id", how="left")
    merged["last_login"] = pd.to_datetime(merged["last_login"], utc=True, errors="coerce")
    return merged


def group_access_by_user(merged: pd.DataFrame) -> dict[str, dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for _, row in merged.iterrows():
        user_id = str(row["user_id"])
        if user_id not in grouped:
            grouped[user_id] = {
                "user_id": user_id,
                "username": row["username"],
                "manager": row["manager"],
                "last_login": row["last_login"],
                "account_type": row["account_type"],
                "status": row["status"],
                "roles": set(),
                "access": set(),
            }
        if pd.notna(row.get("role")):
            grouped[user_id]["roles"].add(str(row["role"]))
        if pd.notna(row.get("access")):
            grouped[user_id]["access"].add(str(row["access"]))
    return grouped


def detect_sod_findings(user_map: dict[str, dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for user in user_map.values():
        user_access = user["access"]
        for rule in SOD_RULES:
            if rule.access_a in user_access and rule.access_b in user_access:
                findings.append(
                    Finding(
                        finding_id=f"{rule.rule_id}-{user['user_id']}",
                        finding_type="SoD Conflict",
                        severity=rule.severity,
                        user_id=user["user_id"],
                        username=user["username"],
                        details=rule.risk_description,
                        framework_mapping=rule.framework_mapping,
                        recommended_action=rule.recommended_action,
                    )
                )
    return findings


def detect_dormant_accounts(user_map: dict[str, dict[str, Any]], dormant_days: int = DORMANT_DAYS) -> list[Finding]:
    findings: list[Finding] = []
    threshold = NOW - timedelta(days=dormant_days)
    for user in user_map.values():
        last_login = user["last_login"]
        if pd.isna(last_login):
            details = "No valid last_login timestamp found for account after required parsing."
            severity = "Medium"
        elif last_login < threshold and user["status"] == "active":
            days = (NOW - last_login.to_pydatetime()).days
            details = f"Account is still active but has not logged in for {days} days."
            severity = "Medium"
        else:
            continue

        findings.append(
            Finding(
                finding_id=f"DORM-{user['user_id']}",
                finding_type="Dormant Account",
                severity=severity,
                user_id=user["user_id"],
                username=user["username"],
                details=details,
                framework_mapping=["SOX-ITGC", "NIST PR.AC-1", "SOC2 CC6"],
                recommended_action="Disable, recertify, or document continued business need.",
            )
        )
    return findings


def detect_excessive_privilege(user_map: dict[str, dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for user in user_map.values():
        access = user["access"]
        risky = sorted(access.intersection(HIGH_RISK_ACCESS))
        if len(risky) >= 2:
            findings.append(
                Finding(
                    finding_id=f"EXCESS-{user['user_id']}",
                    finding_type="Excessive Privilege",
                    severity="High",
                    user_id=user["user_id"],
                    username=user["username"],
                    details=f"User holds multiple high-risk entitlements: {', '.join(risky)}.",
                    framework_mapping=["SOX-ITGC", "NIST PR.AC-4", "SOC2 CC6"],
                    recommended_action="Reduce access to least privilege and validate role design.",
                )
            )
    return findings


def detect_privileged_review_flags(user_map: dict[str, dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for user in user_map.values():
        access = user["access"]
        privileged = sorted(access.intersection(PRIVILEGED_ACCESS))
        if privileged:
            severity = "High" if user["account_type"] != "service" else "Medium"
            findings.append(
                Finding(
                    finding_id=f"PRIV-{user['user_id']}",
                    finding_type="Privileged Access Review",
                    severity=severity,
                    user_id=user["user_id"],
                    username=user["username"],
                    details=f"Privileged access detected: {', '.join(privileged)}.",
                    framework_mapping=["SOX-ITGC", "NIST PR.AC-6", "SOC2 CC6"],
                    recommended_action="Confirm approval, scope, monitoring, and break-glass justification.",
                )
            )
    return findings


def analyze_frames(users: pd.DataFrame, user_roles: pd.DataFrame, role_access: pd.DataFrame) -> AnalysisResponse:
    merged = merge_user_access(users, user_roles, role_access)
    user_map = group_access_by_user(merged)

    findings: list[Finding] = []
    findings.extend(detect_sod_findings(user_map))
    findings.extend(detect_dormant_accounts(user_map))
    findings.extend(detect_excessive_privilege(user_map))
    findings.extend(detect_privileged_review_flags(user_map))

    findings_by_type = pd.Series([f.finding_type for f in findings]).value_counts().to_dict() if findings else {}
    findings_by_severity = pd.Series([f.severity for f in findings]).value_counts().to_dict() if findings else {}

    summary = Summary(
        total_users=len(users["user_id"].dropna().unique()),
        total_findings=len(findings),
        findings_by_type=findings_by_type,
        findings_by_severity=findings_by_severity,
    )
    return AnalysisResponse(summary=summary, findings=findings)


def seed_sample_reviews(force_reset: bool = False) -> dict[str, ReviewItem]:
    global review_store
    if review_store and not force_reset:
        return review_store

    users, user_roles, role_access = build_sample_frames()
    merged = merge_user_access(users, user_roles, role_access)
    user_map = group_access_by_user(merged)
    analysis = analyze_frames(users, user_roles, role_access)

    new_store: dict[str, ReviewItem] = {}
    for finding in analysis.findings:
        manager = user_map[finding.user_id]["manager"]
        due_date = (NOW + timedelta(days=14)).date().isoformat()
        review_id = f"REV-{uuid4().hex[:8].upper()}"
        new_store[review_id] = ReviewItem(
            review_id=review_id,
            finding_id=finding.finding_id,
            user_id=finding.user_id,
            username=finding.username,
            manager=manager,
            finding_type=finding.finding_type,
            severity=finding.severity,
            status="PENDING",
            due_date=due_date,
            comments=None,
            decision_timestamp=None,
            recommended_action=finding.recommended_action,
        )

    review_store = new_store
    return review_store


def build_review_summary(items: list[ReviewItem]) -> ReviewSummary:
    by_status = pd.Series([item.status for item in items]).value_counts().to_dict() if items else {}
    today = NOW.date()
    overdue_reviews = sum(1 for item in items if item.status == "PENDING" and datetime.fromisoformat(item.due_date).date() < today)
    return ReviewSummary(
        total_reviews=len(items),
        by_status=by_status,
        overdue_reviews=overdue_reviews,
    )


@app.get("/")
def root() -> dict[str, str]:
    return {
        "message": "GRC Risk Engine API is running.",
        "docs": "/docs",
        "sample_analysis": "/analyze/sample",
        "sample_reviews": "/reviews/sample",
    }


@app.get("/analyze/sample", response_model=AnalysisResponse)
def analyze_sample() -> AnalysisResponse:
    users, user_roles, role_access = build_sample_frames()
    return analyze_frames(users, user_roles, role_access)


@app.post("/analyze/upload", response_model=AnalysisResponse)
async def analyze_upload(
    users_file: UploadFile = File(...),
    user_roles_file: UploadFile = File(...),
    role_access_file: UploadFile = File(...),
) -> AnalysisResponse:
    users = await read_csv_upload(users_file)
    user_roles = await read_csv_upload(user_roles_file)
    role_access = await read_csv_upload(role_access_file)
    return analyze_frames(users, user_roles, role_access)


@app.get("/export/sample-findings")
def export_sample_findings() -> dict[str, Any]:
    users, user_roles, role_access = build_sample_frames()
    analysis = analyze_frames(users, user_roles, role_access)
    return {
        "generated_at": NOW.isoformat(),
        "summary": analysis.summary.model_dump(),
        "findings": [finding.model_dump() for finding in analysis.findings],
    }


@app.get("/reviews/sample", response_model=ReviewListResponse)
def get_sample_reviews(reset: bool = False) -> ReviewListResponse:
    items = list(seed_sample_reviews(force_reset=reset).values())
    return ReviewListResponse(summary=build_review_summary(items), review_items=items)


@app.patch("/reviews/{review_id}", response_model=ReviewItem)
def update_review_decision(review_id: str, decision: ReviewDecisionRequest) -> ReviewItem:
    seed_sample_reviews(force_reset=False)
    review = review_store.get(review_id)
    if review is None:
        raise HTTPException(status_code=404, detail=f"Review item {review_id} not found.")

    updated_review = review.model_copy(
        update={
            "status": decision.status,
            "comments": decision.comments,
            "decision_timestamp": datetime.now(UTC).isoformat(),
        }
    )
    review_store[review_id] = updated_review
    return updated_review


@app.get("/reviews/manager/{manager_name}", response_model=ReviewListResponse)
def get_reviews_by_manager(manager_name: str) -> ReviewListResponse:
    seed_sample_reviews(force_reset=False)
    items = [item for item in review_store.values() if item.manager.lower() == manager_name.lower()]
    return ReviewListResponse(summary=build_review_summary(items), review_items=items)


def main() -> None:
    users, user_roles, role_access = build_sample_frames()
    analysis = analyze_frames(users, user_roles, role_access)
    print("=== SUMMARY ===")
    print(analysis.summary.model_dump())
    print("\n=== FINDINGS ===")
    for finding in analysis.findings:
        print(finding.model_dump())

    print("\n=== SEEDED REVIEWS ===")
    reviews = seed_sample_reviews(force_reset=True)
    for review in reviews.values():
        print(review.model_dump())


if __name__ == "__main__":
    main()
