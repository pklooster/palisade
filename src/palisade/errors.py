class PalisadeError(Exception):
    pass


class ConfigError(PalisadeError):
    pass


class PluginError(PalisadeError):
    pass


class IntelError(PalisadeError):
    pass


class ScanError(PalisadeError):
    pass


class TargetError(PalisadeError):
    pass
