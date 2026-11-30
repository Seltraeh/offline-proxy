// SPDX-FileCopyrightText: 2026 Evan Martine
// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once
#include <serverconfig.h>

#if defined(CONTENT_PROVIDER) && CONTENT_PROVIDER
void PostQuest_Attach();
void PostQuest_Detach();
#else
static inline void PostQuest_Attach() {}
static inline void PostQuest_Detach() {}
#endif
