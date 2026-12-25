#ifndef USER_TA_HEADER_DEFINES_H
#define USER_TA_HEADER_DEFINES_H
#include <model_guard_ta.h>
#define TA_UUID        TA_MODEL_GUARD_UUID
#define TA_FLAGS       TA_FLAG_EXEC_DDR
#define TA_STACK_SIZE  (8 * 1024)
#define TA_DATA_SIZE   (128 * 1024)
#define TA_VERSION     "1.0"
#define TA_DESCRIPTION "TrustInfer Model Guard TA"
#endif
