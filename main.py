"""
Scanner Service - Internal service for vulnerability scanning
"""
import asyncio
import json
import logging
import os
import subprocess
import tempfile
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

import aiohttp
import jwt
import redis.asyncio as aioredis
from fastapi import FastAPI, HTTPException, Header, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, HttpUrl

from app.config import settings
from app.exceptions import ServiceException
from app.logging_config import setup_logging
from app.models import ScanRequest, ScanResponse, Vulnerability
from app.vulnerability_scanners import (
    scan_with_github_advisory,
    scan_with_nvd,
    scan_with_osv,
    scan_with_owasp,
)

# Setup logging
logger = setup_logging()

# Global variables
redis_client: Optional[aioredis.Redis] = None
jwt_secret_key: str = os.getenv("JWT_SECRET_KEY", "")
jwt_algorithm: str = os.getenv("JWT_ALGORITHM", "HS256")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager for startup and shutdown"""
    global redis_client
    
    # Startup
    logger.info("Starting Scanner Service...")
    
    # Sync NTP clock
    try:
        import ntplib
        ntp_client = ntplib.NTPClient()
        response = ntp_client.request('pool.ntp.org', version=3)
        system_time = time.time()
        ntp_time = response.tx_time
        drift = abs(ntp_time - system_time)
        
        if drift > 1.0:
            logger.warning(f"Clock drift detected: {drift:.2f} seconds")
        else:
            logger.info(f"Clock synchronized. Drift: {drift:.3f} seconds")
    except Exception as e:
        logger.error(f"Failed to sync NTP clock: {e}")
    
    # Initialize Redis
    try:
        redis_url = os.getenv("REDIS_URL", "redis://localhost:6379")
        redis_client = await aioredis.from_url(redis_url, decode_responses=True)
        await redis_client.ping()
        logger.info("Redis connection established")
    except Exception as e:
        logger.error(f"Failed to connect to Redis: {e}")
        redis_client = None
    
    yield
    
    # Shutdown
    logger.info("Shutting down Scanner Service...")
    if redis_client:
        await redis_client.close()


app = FastAPI(
    title="Dependency Scanner Service",
    description="""
    Internal service for scanning repositories for vulnerable dependencies.
    
    ## Features
    
    * **Multi-Package Manager Support**: npm, Python, Maven, Gradle, Go, Rust, Ruby
    * **Recursive Detection**: Automatically finds all dependency files in repository
    * **Multiple Vulnerability Sources**: OSV, OWASP, NVD, GitHub Advisory
    * **Latest Version Lookup**: Queries package registries for latest safe versions
    * **Caching**: Redis-based caching for scan results
    
    ## Authentication
    
    All endpoints require JWT authentication from Auth Service.
    """,
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    tags_metadata=[
        {
            "name": "Internal",
            "description": "Internal endpoints (require JWT authentication)",
        },
        {
            "name": "Health",
            "description": "Health check endpoint",
        },
    ],
)


@app.exception_handler(ServiceException)
async def service_exception_handler(request, exc: ServiceException):
    """Handle custom service exceptions"""
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.message, "detail": exc.detail},
    )


@app.exception_handler(Exception)
async def general_exception_handler(request, exc: Exception):
    """Handle general exceptions"""
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"error": "Internal server error", "detail": str(exc)},
    )


def validate_jwt_token(token: str) -> Dict:
    """
    Validate JWT token and extract claims
    
    Args:
        token: JWT token string
    
    Returns:
        Decoded token claims
    
    Raises:
        ServiceException: If token is invalid or expired
    """
    try:
        payload = jwt.decode(
            token,
            jwt_secret_key,
            algorithms=[jwt_algorithm],
        )
        return payload
    except jwt.ExpiredSignatureError:
        raise ServiceException(
            message="JWT token expired",
            detail="Token has expired",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    except jwt.InvalidTokenError as e:
        raise ServiceException(
            message="Invalid JWT token",
            detail=str(e),
            status_code=status.HTTP_401_UNAUTHORIZED,
        )


def clone_repository(repo_url: str, github_pat: Optional[str] = None) -> Path:
    """
    Clone git repository to temporary directory
    
    Args:
        repo_url: Repository URL
        github_pat: GitHub Personal Access Token (optional)
    
    Returns:
        Path to cloned repository
    """
    temp_dir = tempfile.mkdtemp()
    
    try:
        # Construct git URL with token if provided (supports GitHub Enterprise hosts)
        if github_pat and repo_url.startswith("https://"):
            url_with_token = repo_url.replace(
                "https://",
                f"https://{github_pat}@",
                1,
            )
        else:
            url_with_token = repo_url
        
        # Clone repository
        result = subprocess.run(
            ["git", "clone", "--depth", "1", url_with_token, temp_dir],
            capture_output=True,
            text=True,
            timeout=300,
        )
        
        if result.returncode != 0:
            raise ServiceException(
                message="Failed to clone repository",
                detail=result.stderr,
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        
        return Path(temp_dir)
    except subprocess.TimeoutExpired:
        raise ServiceException(
            message="Repository clone timeout",
            detail="Clone operation took too long",
            status_code=status.HTTP_408_REQUEST_TIMEOUT,
        )
    except Exception as e:
        raise ServiceException(
            message="Failed to clone repository",
            detail=str(e),
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


def detect_dependencies(repo_path: Path) -> List[Dict]:
    """
    Detect and parse dependency files in repository (recursively)
    
    Args:
        repo_path: Path to repository root
    
    Returns:
        List of detected dependencies with metadata
    """
    dependencies = []
    
    # Recursively find all dependency files
    dependency_files = {
        "package.json": ("npm", parse_package_json),
        "package-lock.json": ("npm", None),  # Skip lock files
        "yarn.lock": ("npm", None),
        "requirements.txt": ("pip", parse_requirements_txt),
        "requirements-dev.txt": ("pip", parse_requirements_txt),
        "Pipfile": ("pip", parse_pipfile),
        "poetry.lock": ("pip", None),
        "pom.xml": ("maven", parse_pom_xml),
        "build.gradle": ("gradle", parse_gradle),
        "build.gradle.kts": ("gradle", parse_gradle),
        "gradle.properties": ("gradle", parse_gradle_properties),
        "go.mod": ("go", parse_go_mod),
        "go.sum": ("go", None),  # Skip sum files
        "Gemfile": ("ruby", parse_gemfile),
        "Gemfile.lock": ("ruby", None),
        "Cargo.toml": ("cargo", parse_cargo_toml),
        "Cargo.lock": ("cargo", None),
    }
    
    # Find all dependency files recursively (excluding node_modules, .git, etc.)
    exclude_dirs = {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv", "target", "build", "dist"}
    
    for file_path in repo_path.rglob("*"):
        if file_path.is_file():
            # Skip if in excluded directory
            if any(excluded in file_path.parts for excluded in exclude_dirs):
                continue
            
            file_name = file_path.name
            if file_name in dependency_files:
                manager, parser = dependency_files[file_name]
                if parser:
                    try:
                        deps = parser(file_path, repo_path)
                        dependencies.extend(deps)
                        logger.info(f"Found {len(deps)} dependencies in {file_path.relative_to(repo_path)}")
                    except Exception as e:
                        logger.warning(f"Failed to parse {file_path.relative_to(repo_path)}: {e}")
    
    return dependencies


def parse_package_json(file_path: Path, repo_path: Path) -> List[Dict]:
    """Parse package.json file"""
    dependencies = []
    try:
        with open(file_path) as f:
            data = json.load(f)
            deps = data.get("dependencies", {})
            deps.update(data.get("devDependencies", {}))
            
            for name, version in deps.items():
                # Remove version prefixes
                clean_version = version.lstrip("^~>=<")
                dependencies.append({
                    "name": name,
                    "version": clean_version,
                    "file": str(file_path.relative_to(repo_path)),
                    "manager": "npm",
                })
    except Exception as e:
        logger.warning(f"Failed to parse package.json: {e}")
    return dependencies


def parse_requirements_txt(file_path: Path, repo_path: Path) -> List[Dict]:
    """Parse requirements.txt file"""
    dependencies = []
    try:
        with open(file_path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    # Handle ==, >=, <=, ~=, etc.
                    if "==" in line:
                        parts = line.split("==")
                        if len(parts) == 2:
                            dependencies.append({
                                "name": parts[0].strip(),
                                "version": parts[1].strip(),
                                "file": str(file_path.relative_to(repo_path)),
                                "manager": "pip",
                            })
                    elif ">=" in line:
                        parts = line.split(">=")
                        if len(parts) == 2:
                            dependencies.append({
                                "name": parts[0].strip(),
                                "version": parts[1].strip(),
                                "file": str(file_path.relative_to(repo_path)),
                                "manager": "pip",
                            })
    except Exception as e:
        logger.warning(f"Failed to parse requirements.txt: {e}")
    return dependencies


def parse_pipfile(file_path: Path, repo_path: Path) -> List[Dict]:
    """Parse Pipfile (TOML format)"""
    dependencies = []
    try:
        import re
        with open(file_path) as f:
            content = f.read()
            # Simple regex parsing for Pipfile
            deps_section = re.search(r'\[packages\](.*?)(?=\[|$)', content, re.DOTALL)
            if deps_section:
                for line in deps_section.group(1).split('\n'):
                    line = line.strip()
                    if '=' in line and not line.startswith('#'):
                        parts = line.split('=')
                        if len(parts) == 2:
                            name = parts[0].strip().strip('"').strip("'")
                            version_str = parts[1].strip().strip('"').strip("'")
                            version_match = re.search(r'(\d+\.\d+\.\d+)', version_str)
                            if version_match:
                                dependencies.append({
                                    "name": name,
                                    "version": version_match.group(1),
                                    "file": str(file_path.relative_to(repo_path)),
                                    "manager": "pip",
                                })
    except Exception as e:
        logger.warning(f"Failed to parse Pipfile: {e}")
    return dependencies


def parse_pom_xml(file_path: Path, repo_path: Path) -> List[Dict]:
    """Parse pom.xml file"""
    dependencies = []
    try:
        import xml.etree.ElementTree as ET
        tree = ET.parse(file_path)
        root = tree.getroot()
        
        # Parse dependencies
        for dep in root.findall(".//{http://maven.apache.org/POM/4.0.0}dependency"):
            group_id = dep.find("{http://maven.apache.org/POM/4.0.0}groupId")
            artifact_id = dep.find("{http://maven.apache.org/POM/4.0.0}artifactId")
            version = dep.find("{http://maven.apache.org/POM/4.0.0}version")
            
            if group_id is not None and artifact_id is not None and version is not None:
                name = f"{group_id.text}:{artifact_id.text}"
                dependencies.append({
                    "name": name,
                    "version": version.text,
                    "file": str(file_path.relative_to(repo_path)),
                    "manager": "maven",
                })
    except Exception as e:
        logger.warning(f"Failed to parse pom.xml: {e}")
    return dependencies


def parse_gradle(file_path: Path, repo_path: Path) -> List[Dict]:
    """Parse build.gradle or build.gradle.kts file"""
    dependencies = []
    try:
        import re
        with open(file_path) as f:
            content = f.read()
            # Match dependencies block: dependencies { ... }
            deps_block = re.search(r'dependencies\s*\{([^}]+)\}', content, re.DOTALL)
            if deps_block:
                # Match implementation/testImplementation/etc. lines
                for line in deps_block.group(1).split('\n'):
                    # Match: implementation 'group:artifact:version' or implementation("group:artifact:version")
                    match = re.search(r"(?:implementation|api|compile|testImplementation)\s*[\(']([^:]+):([^:]+):([^'\)]+)", line)
                    if match:
                        group, artifact, version = match.groups()
                        name = f"{group}:{artifact}"
                        dependencies.append({
                            "name": name,
                            "version": version.strip("'\" "),
                            "file": str(file_path.relative_to(repo_path)),
                            "manager": "gradle",
                        })
    except Exception as e:
        logger.warning(f"Failed to parse Gradle file: {e}")
    return dependencies


def parse_gradle_properties(file_path: Path, repo_path: Path) -> List[Dict]:
    """Parse gradle.properties for version properties"""
    dependencies = []
    # gradle.properties typically contains version properties, not direct dependencies
    # This is a placeholder - actual dependencies are in build.gradle
    return dependencies


def parse_go_mod(file_path: Path, repo_path: Path) -> List[Dict]:
    """Parse go.mod file"""
    dependencies = []
    try:
        in_require_block = False
        with open(file_path) as f:
            for line in f:
                stripped = line.strip()
                
                # Check if we're entering a require block
                if stripped.startswith("require"):
                    # Single-line require: require module version
                    if not stripped.endswith("("):
                        parts = stripped.split()
                        if len(parts) >= 3 and "// indirect" not in stripped:
                            dependencies.append({
                                "name": parts[1],
                                "version": parts[2],
                                "file": str(file_path.relative_to(repo_path)),
                                "manager": "go",
                            })
                    else:
                        # Multi-line require block: require ( ... )
                        in_require_block = True
                        continue
                
                # Check if we're exiting a require block
                if in_require_block and stripped == ")":
                    in_require_block = False
                    continue
                
                # Inside require block - parse dependency lines
                if in_require_block and stripped and not stripped.startswith("//"):
                    # Skip indirect dependencies
                    if "// indirect" in stripped:
                        continue
                    
                    # Parse: module version or module => version
                    parts = stripped.split()
                    if len(parts) >= 2:
                        # Handle: module => version (replace directive)
                        if "=>" in parts:
                            # Find the => and get module before it
                            arrow_idx = parts.index("=>")
                            if arrow_idx > 0:
                                module_name = parts[0]
                                # Version is after =>
                                if len(parts) > arrow_idx + 1:
                                    version = parts[arrow_idx + 1]
                                else:
                                    continue
                            else:
                                continue
                        else:
                            # Standard: module version
                            module_name = parts[0]
                            version = parts[1]
                        
                        dependencies.append({
                            "name": module_name,
                            "version": version,
                            "file": str(file_path.relative_to(repo_path)),
                            "manager": "go",
                        })
    except Exception as e:
        logger.warning(f"Failed to parse go.mod: {e}")
    return dependencies


def parse_gemfile(file_path: Path, repo_path: Path) -> List[Dict]:
    """Parse Gemfile"""
    dependencies = []
    try:
        with open(file_path) as f:
            for line in f:
                line = line.strip()
                if line.startswith("gem ") and '"' in line:
                    # Simple parsing - extract gem name
                    parts = line.split('"')
                    if len(parts) >= 2:
                        name = parts[1]
                        version = parts[2] if len(parts) > 2 else "unknown"
                        dependencies.append({
                            "name": name,
                            "version": version.replace('"', '').replace(',', '').strip(),
                            "file": str(file_path.relative_to(repo_path)),
                            "manager": "ruby",
                        })
    except Exception as e:
        logger.warning(f"Failed to parse Gemfile: {e}")
    return dependencies


def parse_cargo_toml(file_path: Path, repo_path: Path) -> List[Dict]:
    """Parse Cargo.toml file"""
    dependencies = []
    try:
        import re
        with open(file_path) as f:
            content = f.read()
            # Simple regex-based parsing for dependencies
            deps_section = re.search(r'\[dependencies\](.*?)(?=\[|$)', content, re.DOTALL)
            if deps_section:
                for line in deps_section.group(1).split('\n'):
                    line = line.strip()
                    if '=' in line and not line.startswith('#'):
                        parts = line.split('=')
                        if len(parts) == 2:
                            name = parts[0].strip()
                            version_str = parts[1].strip().strip('"').strip("'")
                            # Extract version number
                            version_match = re.search(r'(\d+\.\d+\.\d+)', version_str)
                            if version_match:
                                dependencies.append({
                                    "name": name,
                                    "version": version_match.group(1),
                                    "file": str(file_path.relative_to(repo_path)),
                                    "manager": "cargo",
                                })
    except Exception as e:
        logger.warning(f"Failed to parse Cargo.toml: {e}")
    return dependencies


async def scan_vulnerabilities(dependencies: List[Dict]) -> List[Vulnerability]:
    """
    Scan dependencies for vulnerabilities using fallback logic
    
    Args:
        dependencies: List of detected dependencies
    
    Returns:
        List of vulnerability findings
    """
    all_vulnerabilities = []
    scanned_packages = set()
    
    for dep in dependencies:
        package_name = dep["name"]
        current_version = dep["version"]
        
        # Skip if already scanned
        if package_name in scanned_packages:
            continue
        
        # Check cache first (but always query latest version from registry, not from cache)
        cache_key = f"vuln:{package_name}:{current_version}"
        cached_vulnerabilities = None
        if redis_client:
            cached = await redis_client.get(cache_key)
            if cached:
                try:
                    vuln_data = json.loads(cached)
                    cached_vulnerabilities = [Vulnerability(**v) for v in vuln_data]
                    # Use cached vulnerabilities but still query latest version
                    logger.info(f"Using cached vulnerabilities for {package_name}, but will query latest version from registry")
                except:
                    pass
        
        # Try scanners in order with fallback (or use cached if available)
        vulnerabilities = cached_vulnerabilities if cached_vulnerabilities else []
        
        if not vulnerabilities:
            # 1. Try OSV-Scanner (primary)
            try:
                vulnerabilities = await scan_with_osv(package_name, current_version, dep.get("manager", ""), dep.get("file"))
                if vulnerabilities:
                    logger.info(f"Found {len(vulnerabilities)} vulnerabilities via OSV for {package_name}")
            except Exception as e:
                logger.warning(f"OSV scan failed for {package_name}: {e}")
            
            # 2. Try OWASP Dependency-Check (if OSV failed)
            if not vulnerabilities:
                try:
                    vulnerabilities = await scan_with_owasp(package_name, current_version, dep.get("manager", ""))
                    if vulnerabilities:
                        logger.info(f"Found {len(vulnerabilities)} vulnerabilities via OWASP for {package_name}")
                except Exception as e:
                    logger.warning(f"OWASP scan failed for {package_name}: {e}")
            
            # 3. Try NVD API (if previous failed)
            if not vulnerabilities:
                try:
                    vulnerabilities = await scan_with_nvd(package_name, current_version)
                    if vulnerabilities:
                        logger.info(f"Found {len(vulnerabilities)} vulnerabilities via NVD for {package_name}")
                except Exception as e:
                    logger.warning(f"NVD scan failed for {package_name}: {e}")
            
            # 4. Try GitHub Advisory Database (if previous failed)
            if not vulnerabilities:
                try:
                    vulnerabilities = await scan_with_github_advisory(package_name, current_version)
                    if vulnerabilities:
                        logger.info(f"Found {len(vulnerabilities)} vulnerabilities via GitHub Advisory for {package_name}")
                except Exception as e:
                    logger.warning(f"GitHub Advisory scan failed for {package_name}: {e}")
        
        # Always query latest version from registry (never use cache for version lookup)
        # This ensures we always get the most up-to-date version information
        if vulnerabilities:
            from app.vulnerability_scanners import get_latest_package_version
            logger.info(f"Querying registry for latest version of {package_name} (bypassing cache)")
            latest_version = await get_latest_package_version(package_name, dep.get("manager", ""))
            
            for vuln in vulnerabilities:
                # Set file_path from dependency if not already set
                if not vuln.file_path and dep.get("file"):
                    vuln.file_path = dep.get("file")
                
                if vuln.safe_version == vuln.current_version:
                    # Update safe_version if we found a newer version
                    if latest_version and latest_version != vuln.current_version:
                        vuln.safe_version = latest_version
                        logger.info(f"Updated safe_version to {latest_version} for {package_name} (from registry, bypassed cache)")
                    elif latest_version == vuln.current_version:
                        logger.warning(f"Latest version for {package_name} is same as current ({vuln.current_version}), cannot update")
                    else:
                        logger.warning(f"Could not determine latest version for {package_name} from registry")
                elif latest_version and latest_version != vuln.current_version:
                    # Even if OSV provided a fixed version, check if there's a newer version available
                    # Compare versions (simple string comparison for now)
                    try:
                        from packaging import version
                        if version.parse(latest_version) > version.parse(vuln.safe_version):
                            logger.info(f"Found newer version {latest_version} than OSV fixed version {vuln.safe_version} for {package_name}")
                            vuln.safe_version = latest_version
                    except:
                        # Fallback: if latest_version is different, use it
                        if latest_version != vuln.safe_version:
                            logger.info(f"Using registry latest version {latest_version} for {package_name} (OSV had {vuln.safe_version})")
                            vuln.safe_version = latest_version
        
        # Cache results
        if vulnerabilities and redis_client:
            await redis_client.setex(
                cache_key,
                86400 * 7,  # 7 days
                json.dumps([v.dict() for v in vulnerabilities]),
            )
        
        all_vulnerabilities.extend(vulnerabilities)
        scanned_packages.add(package_name)
    
    return all_vulnerabilities


@app.post(
    "/internal/scan",
    response_model=ScanResponse,
    status_code=status.HTTP_200_OK,
    tags=["Internal"],
    summary="Scan repository for vulnerabilities",
    description="""
    Internal endpoint to scan a GitHub repository for vulnerable dependencies.
    
    **Authentication**: Requires JWT token from Auth Service in `Authorization: Bearer <token>` header.
    
    This endpoint:
    * Clones the repository
    * Recursively detects dependency files (package.json, requirements.txt, go.mod, pom.xml, build.gradle, Gemfile, Cargo.toml)
    * Scans each dependency for vulnerabilities using multiple sources (OSV, OWASP, NVD, GitHub Advisory)
    * Queries package registries for latest safe versions (bypassing cache)
    * Returns structured vulnerability report
    
    **Supported File Types**:
    * npm: package.json
    * Python: requirements.txt, Pipfile
    * Java: pom.xml, build.gradle, build.gradle.kts
    * Go: go.mod
    * Rust: Cargo.toml
    * Ruby: Gemfile
    """,
    response_description="Scan results with vulnerabilities",
)
async def scan_repository(
    request: ScanRequest,
    authorization: Optional[str] = Header(None, description="JWT token from Auth Service"),
):
    """
    Internal endpoint - scan a GitHub repository for vulnerable dependencies
    """
    # Validate JWT token
    if not authorization or not authorization.startswith("Bearer "):
        raise ServiceException(
            message="Missing or invalid authorization header",
            detail="Bearer token required",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    
    token = authorization.replace("Bearer ", "")
    try:
        claims = validate_jwt_token(token)
    except ServiceException:
        raise
    
    # Extract repository URL and GitHub PAT from request (override token if provided)
    repo_url = str(request.repo_url)
    github_pat = request.github_pat or claims.get("github_pat", "")
    
    logger.info(f"Scan request received for repository: {repo_url}")
    
    repo_path = None
    try:
        # Clone repository
        repo_path = clone_repository(repo_url, github_pat)
        
        # Detect dependencies
        dependencies = detect_dependencies(repo_path)
        logger.info(f"Detected {len(dependencies)} dependencies")
        
        # Scan for vulnerabilities
        vulnerabilities = await scan_vulnerabilities(dependencies)
        logger.info(f"Found {len(vulnerabilities)} vulnerabilities")
        
        # Extract repository name
        repo_name = repo_url.rstrip("/").split("/")[-1]
        if "/" in repo_url:
            owner = repo_url.rstrip("/").split("/")[-2]
            repo_name = f"{owner}/{repo_name}"
        
        # Get IST time
        import pytz
        ist = pytz.timezone("Asia/Kolkata")
        scan_time = datetime.now(ist).isoformat()
        
        return ScanResponse(
            repository=repo_name,
            scan_time=scan_time,
            status="completed",
            total_count=len(vulnerabilities),
            vulnerabilities=vulnerabilities,
        )
    except ServiceException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error in scan: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to scan repository: {str(e)}",
        )
    finally:
        # Cleanup
        if repo_path and repo_path.exists():
            import shutil
            shutil.rmtree(repo_path, ignore_errors=True)


@app.get(
    "/health",
    tags=["Health"],
    summary="Health check",
    description="Check if the Scanner Service is healthy and running",
    response_description="Service health status",
)
async def health_check():
    """
    Health check endpoint
    """
    import pytz
    ist = pytz.timezone("Asia/Kolkata")
    ist_time = datetime.now(ist)
    
    return {
        "status": "healthy",
        "version": "1.0.0",
        "timestamp": ist_time.isoformat(),
    }


if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8001,
        log_config=None,
    )