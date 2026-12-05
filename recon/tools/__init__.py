"""Importar os modulos registra as ferramentas no REGISTRY."""

from . import active, analysis, assess, passive  # noqa: F401  (importar registra as ferramentas)
from .base import REGISTRY, dispatch, schemas  # noqa: F401
