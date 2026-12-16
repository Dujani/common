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

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <assert.h>
#include <pthread.h>

#include "logger.h"
#include "message.h"
#include "msgqueue.h"


/**
 * @brief add @p msg to @p queue
 * @param queue the queue to deal with
 * @param msg the ::message to add
 * @returns 0 on success, -1 on error.
 */
int enqueue_message(struct msgqueue *queue, message *msg) {
  msg_node *m;
  node *n;
  size_t queued_messages, queued_bytes;

  if(!queue || !msg)
    return -1;

  pthread_mutex_lock(&(queue->control.mutex));
  if(!queue->control.active) {
    pthread_mutex_unlock(&(queue->control.mutex));

    print( ERROR, "message queue disabled" );

    return -1;
  }

  /*
   * Enforce the queue caps (see msgqueue.h).  The current depth is
   * counted by walking the list under the mutex: consumers dequeue with
   * queue_get() directly, so a stored counter would never be decremented
   * and the queue would stay full forever.  The walk is bounded by
   * MSGQUEUE_MAX_MESSAGES.  On rejection ownership of @p msg stays with
   * the caller, exactly as for a disabled queue.
   */
  queued_messages = 0;
  queued_bytes = 0;
  for(n = queue->list.head; n; n = n->next) {
    queued_messages++;
    if(((msg_node *) n)->msg)
      queued_bytes += ((msg_node *) n)->msg->head.size;
    if(queued_messages >= MSGQUEUE_MAX_MESSAGES ||
       queued_bytes > MSGQUEUE_MAX_BYTES)
      break;
  }

  if(queued_messages >= MSGQUEUE_MAX_MESSAGES ||
     queued_bytes > MSGQUEUE_MAX_BYTES ||
     (size_t) msg->head.size > MSGQUEUE_MAX_BYTES - queued_bytes) {
    pthread_mutex_unlock(&(queue->control.mutex));

    print( ERROR, "message queue full (%zu messages, %zu bytes)",
           queued_messages, queued_bytes );

    return -1;
  }

  if(!(m=malloc(sizeof(msg_node)))) {
    pthread_mutex_unlock(&(queue->control.mutex));
    print( ERROR, "malloc: %s", strerror(errno) );
    return -1;
  }
  m->next=NULL;
  m->msg=msg;

  queue_put(&(queue->list), (node *)m);
  pthread_mutex_unlock(&(queue->control.mutex));

  pthread_cond_broadcast(&(queue->control.cond));

  return 0;
}