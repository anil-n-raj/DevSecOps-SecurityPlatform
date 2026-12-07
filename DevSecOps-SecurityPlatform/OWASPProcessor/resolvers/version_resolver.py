"""
Generic Version Resolver

Determines the best package version recommendation by combining:

1. Dependency Check fixed version
2. Official Package Registry (NuGet, npm, etc.)

Currently supports:
    - NuGet

Future:
    - npm
    - Maven
    - PyPI
"""

from packaging.version import Version, InvalidVersion

from .nuget_resolver import NuGetResolver


class VersionResolver:

    def __init__(self):

        self.nuget = NuGetResolver()

    # ---------------------------------------------------------
    # Public
    # ---------------------------------------------------------

    def resolve(
        self,
        package_name,
        package_manager,
        installed_version,
        dependency_check_version=None
    ):

        latest_registry = None

        source = "DependencyCheck"

        if package_manager and package_manager.lower() == "nuget":
            latest_registry = self.nuget.get_latest_version(
                package_name
            )

               
        # -----------------------------
        # Validate Dependency Check Version
        # -----------------------------
        
        if (
            dependency_check_version
            and latest_registry
            and not self.is_dependency_version_valid(
                dependency_check_version,
                latest_registry
            )
        ):
            dependency_check_version = None
        
        # -----------------------------
        # Decide recommendation
        # -----------------------------
        
        recommended = None
        source = ""
        
        if dependency_check_version:
        
            recommended = dependency_check_version
            source = "DependencyCheck"
        
        elif latest_registry:
        
            recommended = latest_registry
            source = "NuGet"
            
        upgrade_type = self._upgrade_type(
            installed_version,
            recommended
        )

        return {

            "installed_version": installed_version,

            "security_fix_version": dependency_check_version,
            
            "dependency_check_valid":
                dependency_check_version is not None,

            "latest_registry_version": latest_registry,

            "recommended_version": recommended,

            "upgrade_type": upgrade_type,

            "source": source
        }

    # ---------------------------------------------------------
    # Upgrade Classification
    # ---------------------------------------------------------

    def _upgrade_type(
        self,
        current_version,
        target_version
    ):

        if not current_version or not target_version:
            return ""

        try:

            current = Version(current_version)

            target = Version(target_version)

            if target.major > current.major:
                return "Major"

            if target.minor > current.minor:
                return "Minor"

            if target.micro > current.micro:
                return "Patch"

            return "Latest"

        except InvalidVersion:

            return "Unknown"
            
            
    def is_dependency_version_valid(
        self,
        dependency_version,
        latest_registry
    ):
        if not dependency_version or not latest_registry:
            return True
    
        try:
    
            dep = Version(dependency_version)
            latest = Version(latest_registry)
    
            # Dependency Check should never recommend
            # a version newer than the latest version
            # published in the registry.
            if dep > latest:
                return False
    
            # Reject obviously incorrect major versions
            # Example:
            # Registry : 3.1.13
            # NVD      : 7.2.11
            if dep.major > latest.major:
                return False
    
            return True
    
        except InvalidVersion:
    
            return False