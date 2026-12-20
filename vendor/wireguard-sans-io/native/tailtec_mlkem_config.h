#ifndef TAILTEC_MLKEM_CONFIG_H
#define TAILTEC_MLKEM_CONFIG_H

#include <stddef.h>

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX tailtec_mlkem768
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_SERIAL_FIPS202_ONLY

#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#define MLK_CONFIG_CONTEXT_PARAMETER
#define MLK_CONFIG_CONTEXT_PARAMETER_TYPE struct tailtec_mlkem_workspace *

struct tailtec_mlkem_workspace;
void *tailtec_mlkem_workspace_alloc(struct tailtec_mlkem_workspace *workspace,
                                   size_t size, size_t align);
void tailtec_mlkem_workspace_free(struct tailtec_mlkem_workspace *workspace,
                                  void *ptr, size_t size);

#define MLK_CUSTOM_ALLOC(v, T, N, context)                               \
    T *v = (T *)tailtec_mlkem_workspace_alloc(context, sizeof(T) * (N), \
                                             MLK_DEFAULT_ALIGN)
#define MLK_CUSTOM_FREE(v, T, N, context) \
    tailtec_mlkem_workspace_free(context, v, sizeof(T) * (N))

#endif
