"""
NuGet Package Resolver

Gets the latest available package version directly
from the official NuGet API.
"""

import requests


class NuGetResolver:

    BASE_URL = "https://api.nuget.org/v3-flatcontainer"

    def get_latest_version(self, package_name):

        if not package_name:
            return None

        try:

            url = (
                f"{self.BASE_URL}/"
                f"{package_name.lower()}/index.json"
            )

            response = requests.get(
                url,
                timeout=10
            )

            if response.status_code != 200:
                return None

            data = response.json()

            versions = data.get("versions", [])

            if not versions:
                return None
            
            # Remove prerelease/build versions
            stable_versions = [
                v for v in versions
                if "-" not in v
            ]
            
            if stable_versions:
                return stable_versions[-1]
            
            # If only prerelease versions exist
            return versions[-1]

        except Exception as ex:

            print(
                f"NuGet lookup failed "
                f"for {package_name}: {ex}"
            )

            return None