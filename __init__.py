try:
    from .ioc_harvester.plugin import register as _r

    _r()
except ImportError:
    pass
