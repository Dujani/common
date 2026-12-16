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
 * 
 * 
 */

#ifndef MSGQUEUE_H
#define MSGQUEUE_H

#include <stddef.h>

#include "list.h"
#include "control.h"
#include "message.h"

typedef struct msg_node {
  node *next;
  message *msg;   ///< the enqueued message
} msg_node;

struct msgqueue {
  data_control control;
  list list;
};
  
/*
 * Queue caps enforced by enqueue_message(): at most this many messages and
 * at most this many queued payload bytes.  Excess messages are rejected
 * with -1 and ownership stays with the caller (same as for a disabled
 * queue), instead of growing memory without bound.
 */
#define MSGQUEUE_MAX_MESSAGES 1024
#define MSGQUEUE_MAX_BYTES ((size_t)8 * 1024 * 1024)

int enqueue_message(struct msgqueue *, message *);
#endif