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

#include <stdlib.h>
#include <stdint.h>
#include <errno.h>
#include <assert.h>
#include <string.h>
#include <stdio.h>

#include "logger.h"
#include "message.h"

#include "str_array.h"

/**
 * @file str_array.c
 * 
 * this file contain a set of function to work with serialized string array.
 * serialized string arrays are appended to messages, which defines their termination
 * using ::mesg_header.size .
 */

/**
 * @brief append @p string to the string array in @p m
 * @param m the ::message to work with.
 * @param array_offset start offset of the string array insise ::message.data
 * @param string the string to append
 * @returns 0 on success, -1 on error.
 *
 * append @p string to the array of null-terminated string at @p array_offset
 *
 * WARNING: any previous reference to m->data will be invalid
 *          use this function as last write call on you struct
 */
int string_array_add(message *m, size_t array_offset, char *string) {
  char *end, *prev, *array_start, *array_end, *new_data;
  size_t string_len, needed, available, new_size;

  if(!m || !m->data || !string || array_offset > m->head.size)
    return -1;

  end = m->data + m->head.size;
  array_start = m->data + array_offset;

  /*
   * Find where the new string goes: just past the last stored string.
   * The array is terminated by an empty string (a second consecutive
   * NUL) or by the end of the message.  prev must start as NULL and be
   * dereferenced: the old code read it uninitialized and compared the
   * pointer itself against '\0'.
   */
  prev = NULL;
  for(array_end = array_start;
      array_end < end && (*array_end != '\0' || (prev && *prev != '\0'));
      prev = array_end++);

  /*
   * If we ran into the end of the message in the middle of a string,
   * the existing array is malformed (unterminated): refuse to append,
   * which would silently merge the new string into the previous one.
   */
  if(array_end == end && array_end > array_start && *(array_end - 1) != '\0') {
    print( ERROR, "unterminated string in array" );
    return -1;
  }

  string_len = strlen(string);
  if(string_len == SIZE_MAX)
    return -1;
  needed = string_len + 1;
  available = (size_t) (end - array_end);

  if(needed > available) {
    new_size = (size_t) m->head.size + (needed - available);
    if(new_size > UINT16_MAX) {
      print( ERROR, "message too long (string length=%zu)", string_len );
      return -1;
    }

    new_data = realloc(m->data, new_size);
    if(!new_data) {
      print( ERROR, "realloc: %s", strerror(errno) );
      return -1;
    }
    /* recompute array_end: realloc can move memory around */
    array_end = new_data + (array_end - m->data);
    m->data = new_data;
    m->head.size = (uint16_t) new_size;
  }

  memcpy(array_end, string, needed);

  return 0;
}

/**
 * @brief get number of strings contained in the string array.
 * @param m the message containing the string array
 * @param array_start start of the array in @p m
 * @returns the number of NUL-terminated strings stored in the string
 *          array (an empty array counts 0, and a trailing unterminated
 *          string is not counted), or -1 on invalid arguments.
 */
int string_array_size(message *m, char *array_start) {
  char *end, *pos, *nul;
  int n;

  if(!m || !m->data || !array_start)
    return -1;

  end = m->data + m->head.size;

  if(array_start < m->data || array_start > end)
    return -1;

  n = 0;
  pos = array_start;
  while(pos < end && *pos != '\0') {
    nul = memchr(pos, '\0', (size_t) (end - pos));
    if(!nul)
      break; /* unterminated trailing string: do not count it */
    n++;
    pos = nul + 1;
  }

  return n;
}

/**
 * @brief get next string from string array contained in @p m
 * @param m the ::message to work with
 * @param array_start start of the string array
 * @param current_string pointer to current position in the array
 * @returns a pointer to next string on success, NULL if empty, if there
 *          is no next string, or if the candidate string is not
 *          NUL-terminated inside the message.  Every returned string is
 *          guaranteed NUL-terminated within @p m, so callers may safely
 *          use it as a C string.
 */
char *string_array_next(message *m, char *array_start, char *current_string) {
  char *end, *candidate, *nul;

  if(!m || !m->data || !array_start)
    return NULL;

  end = m->data + m->head.size;

  if(array_start < m->data || array_start > end)
    return NULL;

  if(array_start == end || *array_start == '\0')
    return NULL; /* empty array */

  if(!current_string) {
    candidate = array_start;
  } else {
    if(current_string < array_start || current_string >= end)
      return NULL;

    nul = memchr(current_string, '\0', (size_t) (end - current_string));
    if(!nul)
      return NULL; /* current string is unterminated: stop here */

    candidate = nul + 1;
    if(candidate >= end || *candidate == '\0')
      return NULL; /* end of message or empty-string terminator */
  }

  /* never hand out a string that is not terminated inside the message */
  if(!memchr(candidate, '\0', (size_t) (end - candidate)))
    return NULL;

  return candidate;
}
