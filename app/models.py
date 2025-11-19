"""Pydantic models for request/response validation"""
from typing import List, Optional

from pydantic import BaseModel, Field, HttpUrl


class Vulnerability(BaseModel):
    """Vulnerability finding model"""
    package_name: str
    current_version: str
    safe_version: str
    severity: str
    cve: str
    cvs_score: Optional[float] = None
    description: Optional[str] = None
    file_path: Optional[str] = None
    package_manager: Optional[str] = None


class ScanRequest(BaseModel):
    """Request model for scan endpoint"""
    repo_url: HttpUrl = Field(..., example="https://github.com/owner/repository")
    github_pat: Optional[str] = Field(None, example="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
    
    class Config:
        schema_extra = {
            "example": {
                "repo_url": "https://github.com/owner/repository",
                "github_pat": "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
            }
        }


class ScanResponse(BaseModel):
    """Response model for scan endpoint"""
    repository: str = Field(..., example="owner/repository")
    scan_time: str = Field(..., example="2025-11-19T12:30:00+05:30")
    status: str = Field(..., example="completed")
    total_count: int = Field(..., example=2)
    vulnerabilities: List[Vulnerability] = Field(..., example=[])
    
    class Config:
        schema_extra = {
            "example": {
                "repository": "owner/repository",
                "scan_time": "2025-11-19T12:30:00+05:30",
                "status": "completed",
                "total_count": 2,
                "vulnerabilities": [
                    {
                        "package_name": "lodash",
                        "current_version": "4.17.19",
                        "safe_version": "4.17.21",
                        "severity": "high",
                        "cve": "CVE-2021-23337",
                        "cvs_score": 7.5,
                        "description": "Prototype pollution vulnerability",
                        "file_path": "package.json",
                        "package_manager": "npm"
                    }
                ]
            }
        }

