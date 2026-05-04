module trojan_and (
    input wire A,
    input wire B,
    input wire trigger,
    output wire Y
);

wire normal_output;

/* Original Logic */
assign normal_output = A & B;

/* Hardware Trojan Payload
   If trigger = 1
   output becomes inverted
*/

assign Y = (trigger) ? ~normal_output : normal_output;

endmodule