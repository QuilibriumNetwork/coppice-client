#include <stdint.h>
#include <stddef.h>
int32_t coppice_fixture_setup(uint8_t *,size_t,size_t *);
int32_t coppice_fixture_register(const uint8_t *,size_t);
int32_t coppice_fixture_exchange(uint32_t,const uint8_t *,const uint8_t *,size_t,uint8_t *,size_t,size_t *);
