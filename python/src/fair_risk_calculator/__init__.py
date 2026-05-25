"""FAIR risk calculator — quantitative cyber risk analysis.

Implements the Factor Analysis of Information Risk (FAIR) model for
calculating Loss Event Frequency, Loss Magnitude, and annualized risk
using deterministic formulas and Monte Carlo simulation.
"""

from .calculator import (
    calculate_risk,
    compare_scenarios,
    annualized_risk_reduction,
)
from .monte_carlo import monte_carlo_risk
from .taxonomy import fair_taxonomy

__all__ = [
    "calculate_risk",
    "compare_scenarios",
    "annualized_risk_reduction",
    "monte_carlo_risk",
    "fair_taxonomy",
]

__version__ = "1.0.0"
