from resolvers.version_resolver import VersionResolver

resolver = VersionResolver()

result = resolver.resolve(
    package_name="ICSharpCode.SharpZipLib",
    package_manager="nuget",
    installed_version="0.85.5",
    dependency_check_version="1.3.3"
)

print(result)