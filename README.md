# GRC / IAM Risk Engine

A FastAPI based portfolio project that analyzes user role entitlement data to detect access governance risks and support lightweight user access reviews.

## Features
- Detects Segregation of Duties (SoD) conflicts
- Flags dormant accounts
- Identifies excessive privilege
- Flags privileged access for review
- Creates sample User Access Review (UAR) items
- Supports manager decision updates through API endpoints

## Tech Stack
- Python
- FastAPI
- Pandas
- Pydantic

## Endpoints
- `GET /analyze/sample` — run analysis on sample data
- `POST /analyze/upload` — run analysis on uploaded CSV data
- `GET /reviews/sample` — generate sample review items
- `PATCH /reviews/{review_id}` — update a review decision
- `GET /reviews/manager/{manager_name}` — filter reviews by manager

## How to Run
```bash
pip install -r requirements.txt
python -m uvicorn main:app --reload