/* cSploit - a simple penetration testing suite
 * Copyright (C) 2014  Massimo Dragano aka tux_mind <tux_mind@csploit.org>
 * 
 * cSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 * 
 * cSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * 
 * You should have received a copy of the GNU General Public License
 * along with cSploit.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <stddef.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>

#include "logger.h"
#include "sorted_arraylist.h"

/**
 * @brief retrieve the index of a ::comparable_item by it's @p id
 * @param a the ::array
 * @param id the ::comparable_item.id to search for
 * @returns the ::comparable_item index on success, -1 if not found
 *          (including an empty or invalid array).
 */
static long sortedarray_search_index(array *a, uint32_t id) {
  comparable_item *cur;
  long imin, imax, imid;

  if(!a || !a->data || a->size <= 0)
    return -1;

  imin = 0;
  imax = a->size - 1;

  while(imin < imax) {

    imid = (imax - imin)/2 + imin; // avoid overflow

    cur = (comparable_item *) a->data[imid];

    if(!cur)
      return -1;

    if(cur->id < id) {
      imin = imid + 1;
    } else {
      imax = imid;
    }
  }

  cur = (comparable_item *) a->data[imax];

  if (cur && cur->id == id)
    return imax;

  return -1;
}

/**
 * @brief insert @p i in @p a, keeping @p a sorted by id
 * @param a the ::array
 * @param i the ::comparable_item
 * @returns 0 on success, -1 on error.
 */
int sortedarray_ins(array *a, comparable_item *i) {
  comparable_item **itmp;
  long pos;

  if(!a || !i || a->size < 0 || (a->size > 0 && !a->data))
    return -1;

  if((size_t) a->size >= SIZE_MAX / sizeof(comparable_item *))
    return -1;

  itmp = realloc(a->data, (size_t) (a->size + 1) * sizeof(comparable_item *));

  if(!itmp) {
    print( ERROR, "realloc: %s", strerror(errno));
    return -1;
  }

  a->data = (void **) itmp;

  /* shift larger items right; equal ids keep their relative order */
  pos = a->size;
  while(pos > 0 && a->data[pos - 1] &&
        ((comparable_item *) a->data[pos - 1])->id > i->id) {
    a->data[pos] = a->data[pos - 1];
    pos--;
  }

  a->data[pos] = i;
  a->size++;

  return 0;
}

/**
 * @brief remove @p i from @p a, preserving the order of the rest
 * @param a the ::array
 * @param i the ::comparable_item
 * @returns 0 on success (also when @p i is absent or @p a is empty),
 *          -1 on invalid arguments.
 */
int sortedarray_del(array *a, comparable_item *i) {
  void **atmp;
  long index;

  if(!a || !i)
    return -1;

  if(a->size <= 0 || !a->data) {
    a->size = 0;
    a->data = NULL;
    return 0;
  }

  index = sortedarray_search_index(a, i->id);

  if(index == -1) {
    return 0;
  }

  /*
   * Close the gap by shifting the following items left, so the array
   * stays sorted.  (The old code moved the last element around after a
   * shrinking realloc, which was fragile and obscured the ordering.)
   */
  if(index < a->size - 1) {
    memmove(&(a->data[index]), &(a->data[index + 1]),
            (size_t) (a->size - index - 1) * sizeof(void *));
  }

  a->size--;

  if(a->size == 0) {
    free(a->data);
    a->data = NULL;
    return 0;
  }

  /* shrink best-effort: keeping the larger allocation is harmless */
  atmp = realloc(a->data, (size_t) a->size * sizeof(comparable_item *));
  if(atmp)
    a->data = atmp;

  return 0;
}

/**
 * @brief get a ::comparable_item with ::comparable_item.id == @p id from @p a
 * @param a the ::array
 * @param i the ::comparable_item
 * @returns the item, or NULL if absent or @p a is empty/invalid.
 */
comparable_item *sortedarray_get(array *a, uint32_t id) {
  long index;

  index = sortedarray_search_index(a, id);

  if(index == -1)
    return NULL;

  return (comparable_item *) a->data[index];
}
