#!/usr/bin/env python3
"""
PAM Consultant Agent - Progress Tracker

Provides progress tracking for long-running operations.
Supports console output and optional file-based checkpointing.
"""

import json
import sys
import time
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, TypeVar

T = TypeVar('T')


@dataclass
class ProgressState:
    """State of a progress tracker."""
    task_name: str
    total_items: int
    processed_items: int
    start_time: str
    last_update: str
    status: str = "in_progress"
    current_item: Optional[str] = None
    errors: int = 0
    warnings: int = 0
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class ProgressTracker:
    """
    Progress tracker for long-running PAM operations.

    Features:
    - Console progress bar
    - ETA calculation
    - Checkpoint/resume support
    - Error counting

    Usage:
        tracker = ProgressTracker("Processing accounts", total=1000)

        for account in tracker.iterate(accounts):
            process(account)
            if has_error:
                tracker.log_error()

        tracker.complete()

    Or with context manager:
        with ProgressTracker("Processing", total=100) as tracker:
            for item in tracker.iterate(items):
                process(item)
    """

    def __init__(
        self,
        task_name: str,
        total: int = 0,
        checkpoint_path: Optional[Path] = None,
        show_progress: bool = True,
        update_interval: float = 0.5
    ):
        self.task_name = task_name
        self.total = total
        self.processed = 0
        self.errors = 0
        self.warnings = 0
        self.start_time = datetime.utcnow()
        self.last_update_time = self.start_time
        self.show_progress = show_progress
        self.update_interval = update_interval
        self.checkpoint_path = checkpoint_path
        self.current_item: Optional[str] = None
        self.metadata: Dict[str, Any] = {}
        self._last_print_time = 0.0

        # Try to resume from checkpoint
        if checkpoint_path and checkpoint_path.exists():
            self._load_checkpoint()

    def _load_checkpoint(self):
        """Load state from checkpoint file."""
        try:
            with open(self.checkpoint_path, 'r') as f:
                state = json.load(f)
                self.processed = state.get('processed_items', 0)
                self.errors = state.get('errors', 0)
                self.warnings = state.get('warnings', 0)
                self.metadata = state.get('metadata', {})
                print(f"Resumed from checkpoint: {self.processed}/{self.total} processed")
        except Exception as e:
            print(f"Warning: Could not load checkpoint: {e}")

    def _save_checkpoint(self):
        """Save state to checkpoint file."""
        if not self.checkpoint_path:
            return

        state = ProgressState(
            task_name=self.task_name,
            total_items=self.total,
            processed_items=self.processed,
            start_time=self.start_time.isoformat(),
            last_update=datetime.utcnow().isoformat(),
            status="in_progress",
            current_item=self.current_item,
            errors=self.errors,
            warnings=self.warnings,
            metadata=self.metadata
        )

        try:
            self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.checkpoint_path, 'w') as f:
                json.dump(asdict(state), f, indent=2)
        except Exception as e:
            print(f"Warning: Could not save checkpoint: {e}")

    def _format_time(self, seconds: float) -> str:
        """Format seconds as human-readable time."""
        if seconds < 60:
            return f"{seconds:.0f}s"
        elif seconds < 3600:
            minutes = seconds / 60
            return f"{minutes:.1f}m"
        else:
            hours = seconds / 3600
            return f"{hours:.1f}h"

    def _print_progress(self, force: bool = False):
        """Print progress bar to console."""
        if not self.show_progress:
            return

        now = time.time()
        if not force and now - self._last_print_time < self.update_interval:
            return

        self._last_print_time = now

        if self.total > 0:
            pct = (self.processed / self.total) * 100
            bar_width = 30
            filled = int(bar_width * self.processed / self.total)
            bar = '=' * filled + '-' * (bar_width - filled)

            # Calculate ETA
            elapsed = (datetime.utcnow() - self.start_time).total_seconds()
            if self.processed > 0:
                rate = self.processed / elapsed
                remaining = (self.total - self.processed) / rate if rate > 0 else 0
                eta = self._format_time(remaining)
            else:
                eta = "?"

            status = f"\r{self.task_name}: [{bar}] {pct:.1f}% ({self.processed}/{self.total}) ETA: {eta}"

            if self.errors > 0:
                status += f" [Errors: {self.errors}]"

            sys.stdout.write(status)
            sys.stdout.flush()
        else:
            sys.stdout.write(f"\r{self.task_name}: {self.processed} processed...")
            sys.stdout.flush()

    def update(self, item_name: Optional[str] = None):
        """
        Update progress by one item.

        Args:
            item_name: Optional name of current item being processed
        """
        self.processed += 1
        self.current_item = item_name
        self.last_update_time = datetime.utcnow()
        self._print_progress()

        # Checkpoint every 100 items
        if self.checkpoint_path and self.processed % 100 == 0:
            self._save_checkpoint()

    def log_error(self, message: Optional[str] = None):
        """Log an error."""
        self.errors += 1
        if message:
            self.metadata.setdefault('error_messages', []).append(message)

    def log_warning(self, message: Optional[str] = None):
        """Log a warning."""
        self.warnings += 1
        if message:
            self.metadata.setdefault('warning_messages', []).append(message)

    def set_metadata(self, key: str, value: Any):
        """Set metadata value."""
        self.metadata[key] = value

    def iterate(self, items: Iterator[T], item_name_func=None) -> Iterator[T]:
        """
        Iterate over items with progress tracking.

        Args:
            items: Iterable of items to process
            item_name_func: Optional function to get display name from item

        Yields:
            Items from the iterator
        """
        for item in items:
            name = item_name_func(item) if item_name_func else None
            yield item
            self.update(name)

    def complete(self, status: str = "completed"):
        """Mark task as complete."""
        if self.show_progress:
            self._print_progress(force=True)
            print()  # New line after progress bar

        elapsed = (datetime.utcnow() - self.start_time).total_seconds()

        print(f"{self.task_name}: {status}")
        print(f"  Processed: {self.processed}/{self.total}")
        print(f"  Duration: {self._format_time(elapsed)}")
        if self.errors > 0:
            print(f"  Errors: {self.errors}")
        if self.warnings > 0:
            print(f"  Warnings: {self.warnings}")

        # Final checkpoint
        if self.checkpoint_path:
            self._save_checkpoint()

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        if exc_type is None:
            self.complete()
        else:
            self.complete(status="failed")
        return False
