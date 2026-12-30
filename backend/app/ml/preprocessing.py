"""Leak-free scikit-learn preprocessing transformer for login behavior features."""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.preprocessing import StandardScaler

from app.ml.config import FEATURE_NAMES


class FeaturePreprocessor(BaseEstimator, TransformerMixin):
    """Validates, imputes, log-transforms skewed counts, cyclically encodes time, and scales."""

    def __init__(self) -> None:
        self.scaler_: StandardScaler | None = None
        self.elapsed_median_: float = 3600.0
        self.n_features_in_: int = len(FEATURE_NAMES)

    @staticmethod
    def _to_array(X: pd.DataFrame | np.ndarray) -> np.ndarray:
        if isinstance(X, pd.DataFrame):
            missing = [col for col in FEATURE_NAMES if col not in X.columns]
            if missing:
                raise ValueError(f"Missing required ML feature columns: {missing}")
            arr = X.loc[:, list(FEATURE_NAMES)].to_numpy(dtype=np.float64, copy=True)
        else:
            arr = np.asarray(X, dtype=np.float64).copy()
            if arr.ndim == 1:
                arr = arr.reshape(1, -1)
        if arr.shape[1] != len(FEATURE_NAMES):
            raise ValueError(
                f"Expected {len(FEATURE_NAMES)} features in exact schema order, got {arr.shape[1]}."
            )
        return arr

    def _transform_raw(self, arr: np.ndarray, *, elapsed_fill: float) -> np.ndarray:
        # Handle NaNs / infs safely.
        arr = np.where(np.isfinite(arr), arr, np.nan)

        # Indices match FEATURE_NAMES exactly.
        f5 = np.clip(np.nan_to_num(arr[:, 0], nan=0.0), 0.0, 500.0)
        f15 = np.clip(np.nan_to_num(arr[:, 1], nan=0.0), 0.0, 1000.0)
        f60 = np.clip(np.nan_to_num(arr[:, 2], nan=0.0), 0.0, 2000.0)
        hour = np.clip(np.nan_to_num(arr[:, 3], nan=12.0), 0.0, 23.0)
        dow = np.clip(np.nan_to_num(arr[:, 4], nan=0.0), 0.0, 6.0)
        new_dev = np.clip(np.nan_to_num(arr[:, 5], nan=0.0), 0.0, 1.0)
        new_ip = np.clip(np.nan_to_num(arr[:, 6], nan=0.0), 0.0, 1.0)
        elapsed_raw = arr[:, 7]
        missing_elapsed = (np.isnan(elapsed_raw) | (elapsed_raw < 0.0)).astype(np.float64)
        elapsed_clean = np.where(missing_elapsed > 0.5, elapsed_fill, elapsed_raw)
        elapsed_clean = np.clip(elapsed_clean, 0.0, 31536000.0)  # cap at 1 year

        d_ips = np.clip(np.nan_to_num(arr[:, 8], nan=0.0), 0.0, 500.0)
        d_devs = np.clip(np.nan_to_num(arr[:, 9], nan=0.0), 0.0, 500.0)
        rec_ok = np.clip(np.nan_to_num(arr[:, 10], nan=0.0), 0.0, 5000.0)
        rec_fail = np.clip(np.nan_to_num(arr[:, 11], nan=0.0), 0.0, 5000.0)

        # Cyclical encoding for periodic time features.
        hour_sin = np.sin(2.0 * np.pi * hour / 24.0)
        hour_cos = np.cos(2.0 * np.pi * hour / 24.0)
        dow_sin = np.sin(2.0 * np.pi * dow / 7.0)
        dow_cos = np.cos(2.0 * np.pi * dow / 7.0)

        return np.column_stack(
            [
                np.log1p(f5),
                np.log1p(f15),
                np.log1p(f60),
                hour_sin,
                hour_cos,
                dow_sin,
                dow_cos,
                new_dev,
                new_ip,
                np.log1p(elapsed_clean),
                missing_elapsed,
                np.log1p(d_ips),
                np.log1p(d_devs),
                np.log1p(rec_ok),
                np.log1p(rec_fail),
            ]
        )

    def fit(self, X: pd.DataFrame | np.ndarray, y: np.ndarray | None = None) -> FeaturePreprocessor:
        del y
        arr = self._to_array(X)
        elapsed_col = arr[:, 7]
        valid = elapsed_col[np.isfinite(elapsed_col) & (elapsed_col >= 0.0)]
        self.elapsed_median_ = float(np.median(valid)) if valid.size > 0 else 3600.0

        engineered = self._transform_raw(arr, elapsed_fill=self.elapsed_median_)
        self.scaler_ = StandardScaler()
        self.scaler_.fit(engineered)
        return self

    def transform(self, X: pd.DataFrame | np.ndarray) -> np.ndarray:
        if self.scaler_ is None:
            raise RuntimeError("FeaturePreprocessor must be fitted before transform().")
        arr = self._to_array(X)
        engineered = self._transform_raw(arr, elapsed_fill=self.elapsed_median_)
        return self.scaler_.transform(engineered)
