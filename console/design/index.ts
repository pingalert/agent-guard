// The design system's public surface: later code imports from here only. Nothing here knows the API.
export { ICONS, Icon, type IconName } from './icons';
export { STATUSES, type Status, statusMeta } from './status';
export { THEME_CHOICES, THEME_STORAGE_KEY, type ThemeChoice, applyTheme, parseThemeChoice, readThemeChoice, saveThemeChoice, themeAttribute } from './theme';
export { AppShell, type RailItem, type RailLink } from './components/AppShell';
export { Button, type ButtonProps } from './components/Button';
export { ConfirmDialog, type ConfirmDialogProps, type ConfirmTarget, REASON_MAX, type ReasonRule, confirmedReason, reasonProblem } from './components/ConfirmDialog';
export { CopyableId } from './components/CopyableId';
export { type Column, DataTable, type DataTableProps, type FilterDef, type FilterOption, type PageState, pageHref } from './components/DataTable';
export { type DetailField, DetailPanel } from './components/DetailPanel';
export { EmptyState, type StateAction } from './components/EmptyState';
export { ErrorState, type ErrorVariant } from './components/ErrorState';
export { FIELD_MESSAGE, FieldError, type FieldErrors, Form, SelectField, TextField } from './components/Form';
export { PermissionDenied } from './components/PermissionDenied';
export { StatusBadge } from './components/StatusBadge';
export { Timestamp, relativeTime, utcTitle } from './components/Timestamp';
export { Toast, type ToastTone } from './components/Toast';
