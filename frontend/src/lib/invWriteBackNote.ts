// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Translate } from '@/lib/i18n'
import type { DialogsKey } from '@/locales/dialogs'

/** The investigation dialog's ES write-back message. "Wrote back N" leads only
 *  when something was written or nothing else is to be said, as on the triage
 *  page (a held-back reopen alone does not read "Wrote back 0"). */
export function invWriteBackNote(t: Translate<DialogsKey>, count: number, invalid: number, declined: number): string {
  return [
    ...(count > 0 || (invalid === 0 && declined === 0) ? [t('invEsWritten', { count })] : []),
    ...(invalid > 0 ? [t(invalid === 1 ? 'invEsInvalidOne' : 'invEsInvalid', { n: invalid })] : []),
    ...(declined > 0 ? [t(declined === 1 ? 'invEsReopenDeclinedOne' : 'invEsReopenDeclined', { n: declined })] : []),
  ].join('; ')
}
